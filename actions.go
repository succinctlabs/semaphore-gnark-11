package main

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go/aws"
	"github.com/aws/aws-sdk-go/aws/awserr"
	"github.com/aws/aws-sdk-go/aws/client"
	"github.com/aws/aws-sdk-go/aws/credentials"
	"github.com/aws/aws-sdk-go/aws/request"
	"github.com/aws/aws-sdk-go/aws/session"
	"github.com/aws/aws-sdk-go/service/s3"
	"github.com/aws/aws-sdk-go/service/s3/s3manager"
	"github.com/consensys/gnark-crypto/ecc"
	groth16 "github.com/consensys/gnark/backend/groth16/bls12-381"
	"github.com/consensys/gnark/backend/groth16/bls12-381/mpcsetup"
	"github.com/consensys/gnark/backend/solidity"
	cs "github.com/consensys/gnark/constraint/bls12-381"
	"github.com/mattstam/semaphore-gnark-11/drand"
	"github.com/mattstam/semaphore-gnark-11/powersoftau"
	"github.com/mattstam/semaphore-gnark-11/setup"
	"github.com/urfave/cli/v2"
	"golang.org/x/sync/errgroup"
)

const Region = "us-west-1"

// S3 takes at most 5 GiB in one part. Tests lower it.
var phase1PartSize int64 = 5 << 30

// Far from the bucket, one connection uses only a part of the line. Tests lower the part size.
var downloadPartSize int64 = 32 << 20

const downloadConnections = 8

// A part gives up after this many requests in a row that bring no bytes.
const downloadStalls = 10

// computePhase2Hash computes the hash of a Phase2 by serializing and hashing
func computePhase2Hash(phase2 *mpcsetup.Phase2) ([]byte, error) {
	h := sha256.New()
	if _, err := phase2.WriteTo(h); err != nil {
		return nil, fmt.Errorf("serializing phase2 for hash: %w", err)
	}
	return h.Sum(nil), nil
}

func beaconFromContext(cCtx *cli.Context, roundFlag string) ([]byte, uint64, error) {
	round := cCtx.Uint64(roundFlag)
	if round == 0 {
		return nil, 0, fmt.Errorf("missing drand round: set --%s", roundFlag)
	}

	beacon, err := drand.RandomnessFromRound(round)
	if err != nil {
		return nil, 0, err
	}
	return beacon, round, nil
}

func p1i(cCtx *cli.Context) error {
	// sanity check
	if cCtx.Args().Len() != 3 {
		return errors.New("please provide the correct arguments")
	}

	challengeFilePath := cCtx.Args().Get(0)
	power, err := strconv.Atoi(cCtx.Args().Get(1))
	if err != nil {
		return err
	}
	outputFilePath := cCtx.Args().Get(2)

	outputFile, err := os.Create(outputFilePath)
	if err != nil {
		return err
	}
	defer outputFile.Close()

	output := bufio.NewWriter(outputFile)
	if err := powersoftau.WritePhase1(output, challengeFilePath, power); err != nil {
		return err
	}
	return output.Flush()
}

func p1u(cCtx *cli.Context) error {
	if cCtx.Args().Len() != 1 {
		return errors.New("please provide the correct arguments")
	}

	svc, err := GetS3Service(Region, false)
	if err != nil {
		return err
	}
	file, err := os.Open("./trusted-setup/phase1-0")
	if err != nil {
		return err
	}
	defer file.Close()

	_, err = s3manager.NewUploaderWithClient(svc).Upload(&s3manager.UploadInput{
		Bucket: aws.String(cCtx.Args().Get(0)),
		Key:    aws.String("phase1-0"),
		Body:   file,
	})
	return err
}

func p1p(cCtx *cli.Context) error {
	if cCtx.Args().Len() != 2 {
		return errors.New("please provide the correct arguments")
	}

	bucketName := aws.String(cCtx.Args().Get(0))
	count, err := strconv.Atoi(cCtx.Args().Get(1))
	if err != nil {
		return err
	}
	imported, err := os.Stat("./trusted-setup/phase1-0")
	if err != nil {
		return err
	}
	svc, err := GetS3Service(Region, false)
	if err != nil {
		return err
	}

	for i := 1; i <= count; i++ {
		key := aws.String(fmt.Sprintf("phase1-%d", i))
		upload, err := svc.CreateMultipartUpload(&s3.CreateMultipartUploadInput{Bucket: bucketName, Key: key})
		if err != nil {
			return err
		}
		var requests []*request.Request
		for part := int64(1); part <= imported.Size()/phase1PartSize+1; part++ {
			req, _ := svc.UploadPartRequest(&s3.UploadPartInput{Bucket: bucketName, Key: key, UploadId: upload.UploadId, PartNumber: aws.Int64(part)})
			requests = append(requests, req)
		}
		complete, _ := svc.CompleteMultipartUploadRequest(&s3.CompleteMultipartUploadInput{Bucket: bucketName, Key: key, UploadId: upload.UploadId})

		fmt.Printf("%d:", i)
		for _, req := range append(requests, complete) {
			url, err := req.Presign(7 * 24 * time.Hour)
			if err != nil {
				return err
			}
			fmt.Printf(" %s", url)
		}
		fmt.Println()
	}
	return nil
}

func p1c(cCtx *cli.Context) error {
	if cCtx.Args().Len() < 3 {
		return errors.New("please provide the correct arguments")
	}

	urls := cCtx.Args().Slice()
	bucketName := urls[len(urls)-1]
	partUrls, completeUrl := urls[:len(urls)-2], urls[len(urls)-2]

	matches := regexp.MustCompile(`phase1-(\d+)\?`).FindStringSubmatch(completeUrl)
	if matches == nil {
		return errors.New("The presigned URL doesn't contain a phase1 object key")
	}
	index, err := strconv.Atoi(matches[1])
	if err != nil {
		return err
	}

	svc, err := GetS3Service(Region, true, completeUrl)
	if err != nil {
		return err
	}

	fmt.Printf("Downloading previous contribution: phase1-%d\n", index-1)
	inputPath, err := Download(svc, fmt.Sprintf("phase1-%d", index-1), bucketName, true)
	if err != nil {
		return err
	}

	input, err := os.Open(*inputPath)
	if err != nil {
		return err
	}
	defer input.Close()
	outputPath := fmt.Sprintf("./trusted-setup/phase1-%d", index)
	// The contribution has this name until its upload is complete, so that a later run sends only an unsent one.
	outputFile, err := os.OpenFile(outputPath+".unsent", os.O_RDWR|os.O_CREATE, 0o666)
	if err != nil {
		return err
	}
	defer outputFile.Close()

	fmt.Printf("Generating contribution\n")
	bar := startProgress(0)
	defer bar.Stop()
	hash, err := setup.FinishedPhase1(input, outputFile)
	generated := err == nil
	if !generated {
		if err := outputFile.Truncate(0); err != nil {
			return err
		}
		sha := sha256.New()
		output := bufio.NewWriter(io.MultiWriter(outputFile, sha))
		if err := setup.ContributePhase1(input, output, bar.Set); err != nil {
			return err
		}
		if err := output.Flush(); err != nil {
			return err
		}
		hash = sha.Sum(nil)
	}
	bar.Stop()
	if generated {
		fmt.Println("Already generated")
	}

	fmt.Printf("Uploading contribution: phase1-%d\n", index)
	info, err := outputFile.Stat()
	if err != nil {
		return err
	}
	bar = startProgress(info.Size())
	defer bar.Stop()
	type part struct {
		PartNumber int
		ETag       string
	}
	upload := struct {
		XMLName xml.Name `xml:"http://s3.amazonaws.com/doc/2006-03-01/ CompleteMultipartUpload"`
		Part    []part
	}{}
	partSize := (info.Size() + int64(len(partUrls)) - 1) / int64(len(partUrls))
	upload.Part = make([]part, len(partUrls))
	puts, ctx := errgroup.WithContext(context.Background())
	for i, url := range partUrls {
		puts.Go(func() error {
			offset := int64(i) * partSize
			length := min(partSize, info.Size()-offset)
			put, err := http.NewRequestWithContext(ctx, http.MethodPut, url, io.TeeReader(io.NewSectionReader(outputFile, offset, length), bar))
			if err != nil {
				return err
			}
			put.ContentLength = length
			response, err := http.DefaultClient.Do(put)
			if err != nil {
				return err
			}
			message, _ := io.ReadAll(response.Body)
			response.Body.Close()
			if response.StatusCode != http.StatusOK {
				return fmt.Errorf("Upload failed: Status Code: %d: %s", response.StatusCode, message)
			}
			upload.Part[i] = part{i + 1, response.Header.Get("ETag")}
			return nil
		})
	}
	if err := puts.Wait(); err != nil {
		return err
	}
	bar.Stop()

	body, err := xml.Marshal(upload)
	if err != nil {
		return err
	}
	response, err := http.Post(completeUrl, "application/xml", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer response.Body.Close()
	message, err := io.ReadAll(response.Body)
	if err != nil {
		return err
	}
	// S3 can answer 200 and still report an error in the body.
	if response.StatusCode != http.StatusOK || bytes.Contains(message, []byte("<Error>")) {
		return fmt.Errorf("Upload failed: Status Code: %d: %s", response.StatusCode, message)
	}
	if err := outputFile.Close(); err != nil {
		return err
	}
	if err := os.Rename(outputPath+".unsent", outputPath); err != nil {
		return err
	}

	fmt.Printf("Contribution successful!\n")
	fmt.Printf("Once your contribution has been verified by the coordinator, you can attest for it on social media, providing the following info:\n")
	fmt.Printf(" - Contribution URL: http://%s.s3.%s.amazonaws.com/phase1-%d\n", bucketName, Region, index)
	fmt.Printf(" - Contribution Hash: %s\n", hex.EncodeToString(hash))
	return nil
}

func p1v(cCtx *cli.Context) error {
	if cCtx.Args().Len() != 2 {
		return errors.New("please provide the correct arguments")
	}
	index, err := strconv.Atoi(cCtx.Args().Get(0))
	if err != nil {
		return err
	}
	bucketName := cCtx.Args().Get(1)

	svc, err := GetS3Service(Region, true)
	if err != nil {
		return err
	}

	fmt.Printf("Downloading origin: phase1-%d\n", index-1)
	prevPath, err := Download(svc, fmt.Sprintf("phase1-%d", index-1), bucketName, false)
	if err != nil {
		return err
	}
	prev, err := os.Open(*prevPath)
	if err != nil {
		return err
	}
	defer prev.Close()
	fmt.Printf("Downloading current contribution: phase1-%d\n", index)
	nextPath, err := Download(svc, fmt.Sprintf("phase1-%d", index), bucketName, false)
	if err != nil {
		return err
	}
	next, err := os.Open(*nextPath)
	if err != nil {
		return err
	}
	defer next.Close()

	hash := sha256.New()
	if _, err := io.Copy(hash, next); err != nil {
		return err
	}
	fmt.Printf("Verifying contribution with hash: %s\n", hex.EncodeToString(hash.Sum(nil)))
	bar := startProgress(0)
	err = setup.VerifyPhase1(prev, next, bar.Set)
	bar.Stop()
	if err != nil {
		fmt.Println("Phase1 Verification failed:", err.Error())
		return err
	}
	fmt.Printf("Ok!\n")
	return nil
}

func srs(cCtx *cli.Context) error {
	if cCtx.Args().Len() != 3 {
		return errors.New("please provide the correct arguments")
	}

	phase1File, err := os.Open(cCtx.Args().Get(0))
	if err != nil {
		return err
	}
	defer phase1File.Close()
	size, err := strconv.Atoi(cCtx.Args().Get(1))
	if err != nil {
		return err
	}
	outputFilePath := cCtx.Args().Get(2)

	kzgSrs, err := setup.KzgSrs(phase1File, size)
	if err != nil {
		return err
	}

	outputFile, err := os.Create(outputFilePath)
	if err != nil {
		return err
	}
	defer outputFile.Close()

	_, err = kzgSrs.WriteTo(outputFile)
	return err
}

func p2n(cCtx *cli.Context) error {
	if cCtx.Args().Len() != 4 {
		return errors.New("please provide the correct arguments")
	}

	phase1Path := cCtx.Args().Get(0)
	r1csPath := cCtx.Args().Get(1)
	phase2Path := cCtx.Args().Get(2)
	evalsPath := cCtx.Args().Get(3)

	fmt.Println("reading r1cs")
	r1cs, err := readR1CS(r1csPath)
	if err != nil {
		return err
	}

	beacon, round, err := beaconFromContext(cCtx, "beacon-round")
	if err != nil {
		return err
	}
	if round != 0 {
		fmt.Printf("using drand round %d for phase1 beacon\n", round)
	} else {
		fmt.Println("using provided phase1 beacon hex")
	}

	phase1File, err := os.Open(phase1Path)
	if err != nil {
		return err
	}
	defer phase1File.Close()
	phase2File, err := os.Create(phase2Path)
	if err != nil {
		return err
	}
	defer phase2File.Close()
	evalsFile, err := os.Create(evalsPath)
	if err != nil {
		return err
	}
	defer evalsFile.Close()

	fmt.Println("initializing phase2")
	phase2, evals := bufio.NewWriter(phase2File), bufio.NewWriter(evalsFile)
	if err := setup.InitializePhase2(phase1File, beacon, r1cs, phase2, evals); err != nil {
		return fmt.Errorf("initializing phase2: %w", err)
	}
	if err := phase2.Flush(); err != nil {
		return err
	}
	return evals.Flush()
}

func p2c(cCtx *cli.Context) error {
	var err error
	if cCtx.Args().Len() != 2 {
		return errors.New("please provide the correct arguments")
	}

	presignedUploadUrl := cCtx.Args().Get(0)
	bucketName := cCtx.Args().Get(1)

	re := regexp.MustCompile(`phase2(?:-(?<index>\d+))?\?`)
	matches := re.FindStringSubmatch(presignedUploadUrl)
	contributionIndex := 0

	if matches == nil {
		return fmt.Errorf("The presigned URL doesn't contain a phase2 object key")
	}

	if matches[1] != "" {
		contributionIndex, err = strconv.Atoi(matches[1])
		if err != nil {
			return err
		}
	}

	previousContributionObjectKey := "phase2"

	if contributionIndex > 0 {
		previousContributionObjectKey = fmt.Sprintf("%s-%d", previousContributionObjectKey, contributionIndex-1)
	}

	outputPh2Path := fmt.Sprintf("./trusted-setup/phase2-%d", contributionIndex)

	svc, err := GetS3Service(Region, true, presignedUploadUrl)
	if err != nil {
		return err
	}

	fmt.Printf("Downloading previous contribution: %s\n", previousContributionObjectKey)
	inputPh2Path, err := Download(svc, previousContributionObjectKey, bucketName, true)
	if err != nil {
		return err
	}

	inputFile, err := os.Open(*inputPh2Path)
	if err != nil {
		return err
	}
	defer inputFile.Close()

	fmt.Printf("Generating contribution\n")
	// gnark reports no progress, so this shows only the time.
	bar := startProgress(0)
	defer bar.Stop()
	challenge := sha256.New()
	if _, err := io.Copy(challenge, inputFile); err != nil {
		return err
	}
	if _, err := inputFile.Seek(0, io.SeekStart); err != nil {
		return err
	}
	// The contribution has this name until its upload is complete, so that a later run sends only an unsent one.
	unsentPath := outputPh2Path + ".unsent"
	phase2 := &mpcsetup.Phase2{}
	unsent, err := os.Open(unsentPath)
	if err == nil {
		_, err = phase2.ReadFrom(unsent)
		unsent.Close()
	}
	generated := err == nil && bytes.Equal(phase2.Challenge, challenge.Sum(nil))
	if !generated {
		phase2 = &mpcsetup.Phase2{}
		if _, err := phase2.ReadFrom(inputFile); err != nil {
			return fmt.Errorf("reading phase2: %w", err)
		}
		phase2.Contribute()

		outputFile, err := os.Create(unsentPath)
		if err != nil {
			return err
		}
		defer outputFile.Close()
		if _, err := phase2.WriteTo(outputFile); err != nil {
			return fmt.Errorf("writing phase2: %w", err)
		}
		if err := outputFile.Close(); err != nil {
			return err
		}
	}
	bar.Stop()
	if generated {
		fmt.Println("Already generated")
	}

	fmt.Printf("Uploading contribution: phase2-%d\n", contributionIndex)
	err = Upload(unsentPath, presignedUploadUrl)
	if err != nil {
		return err
	}
	if err := os.Rename(unsentPath, outputPh2Path); err != nil {
		return err
	}

	// Compute hash of the contribution
	hashBytes, err := computePhase2Hash(phase2)
	if err != nil {
		return err
	}
	hash := hex.EncodeToString(hashBytes)

	downloadURL := fmt.Sprintf("http://%s.s3.%s.amazonaws.com/phase2-%d",
		bucketName,
		Region,
		contributionIndex,
	)

	fmt.Printf("Contribution successful!\n")
	fmt.Printf("Once your contribution has been verified by the coordinator, you can attest for it on social media, providing the following info:\n")
	fmt.Printf(" - Contribution URL: %s\n", downloadURL)
	fmt.Printf(" - Contribution Hash: %s\n", hash)

	return nil
}

func p2v(cCtx *cli.Context) error {
	if cCtx.Args().Len() != 2 {
		return errors.New("please provide the correct arguments")
	}
	contributionIndex := cCtx.Args().Get(0)
	bucketName := cCtx.Args().Get(1)

	svc, err := GetS3Service(Region, true)
	if err != nil {
		return err
	}

	currentContribution := fmt.Sprintf("phase2-%s", contributionIndex)

	fmt.Printf("Downloading current contribution: %s\n", currentContribution)
	inputPath, err := Download(svc, currentContribution, bucketName, false)
	if err != nil {
		return err
	}

	inputFile, err := os.Open(*inputPath)
	if err != nil {
		return err
	}
	defer inputFile.Close()
	input := &mpcsetup.Phase2{}
	if _, err := input.ReadFrom(inputFile); err != nil {
		return fmt.Errorf("reading contribution: %w", err)
	}

	originKey := "phase2"
	idx, err := strconv.Atoi(contributionIndex)
	if err != nil {
		return err
	}
	if idx > 0 {
		originKey = fmt.Sprintf("phase2-%d", idx-1)
	}

	fmt.Printf("Downloading origin: %s\n", originKey)
	originPath, err := Download(svc, originKey, bucketName, false)
	if err != nil {
		return err
	}

	originFile, err := os.Open(*originPath)
	if err != nil {
		return err
	}
	defer originFile.Close()
	origin := &mpcsetup.Phase2{}
	if _, err := origin.ReadFrom(originFile); err != nil {
		return fmt.Errorf("reading origin: %w", err)
	}

	inputHash, err := computePhase2Hash(input)
	if err != nil {
		return err
	}
	fmt.Printf("Verifying contribution with hash: %s\n", hex.EncodeToString(inputHash))
	bar := startProgress(0)
	err = setup.VerifyContribution(origin, input, bar.Set)
	bar.Stop()
	if err != nil {
		fmt.Println("Phase2 Verification failed:", err.Error())
		return err
	}

	fmt.Printf("Ok!\n")
	return nil
}

func p2u(cCtx *cli.Context) error {
	if cCtx.Args().Len() != 1 {
		return errors.New("please provide the correct arguments")
	}
	bucketName := cCtx.Args().Get(0)

	svc, err := GetS3Service(Region, false)
	if err != nil {
		return err
	}

	// Open the file
	file, err := os.Open("./trusted-setup/phase2")
	if err != nil {
		return err
	}
	defer file.Close()

	// Get file size and read the file content
	fileInfo, err := file.Stat()
	if err != nil {
		return err
	}

	// Create an S3 upload input parameters
	uploadInput := &s3.PutObjectInput{
		Bucket:        aws.String(bucketName),
		Key:           aws.String(filepath.Base("phase2")),
		Body:          file,
		ContentLength: aws.Int64(fileInfo.Size()),
	}

	// Upload the file
	_, err = svc.PutObject(uploadInput)
	if err != nil {
		return err
	}

	return nil
}

func presigned(cCtx *cli.Context) error {
	if cCtx.Args().Len() != 2 {
		return errors.New("please provide the correct arguments")
	}

	bucketName := cCtx.Args().Get(0)
	countStr := cCtx.Args().Get(1)

	count, err := strconv.Atoi(countStr)
	if err != nil {
		return err
	}

	putLifetime := 7 * 24 * time.Hour

	svc, err := GetS3Service(Region, false)
	if err != nil {
		return err
	}

	for i := 0; i < count; i++ {
		// Create the PutObjectInput parameters
		putObjectInput := &s3.PutObjectInput{
			Bucket: aws.String(bucketName),
			Key:    aws.String(fmt.Sprintf("phase2-%d", i)),
		}

		// Create a request object for PutObject
		req, _ := svc.PutObjectRequest(putObjectInput)

		// Presign the request with the specified expiration
		putURLStr, err := req.Presign(putLifetime) // Use the PUT lifetime
		if err != nil {
			return err
		}

		fmt.Printf("%d: %s\n", i, putURLStr)

	}

	return nil
}

func keys(cCtx *cli.Context) error {
	// Validate argument count
	if cCtx.Args().Len() != 4 {
		return fmt.Errorf("usage: key <phase1Path> <phase2Path> <evalsPath> <r1csPath>\n\nProvided %d arguments, need 4", cCtx.Args().Len())
	}

	// Extract paths
	phase1Path := cCtx.Args().Get(0)
	phase2Path := cCtx.Args().Get(1)
	evalsPath := cCtx.Args().Get(2)
	r1csPath := cCtx.Args().Get(3)

	// Validate all input files exist
	inputFiles := []struct {
		path string
		name string
	}{
		{phase1Path, "phase1"},
		{phase2Path, "phase2"},
		{evalsPath, "evals"},
		{r1csPath, "r1cs"},
	}

	for _, f := range inputFiles {
		if _, err := os.Stat(f.path); os.IsNotExist(err) {
			return fmt.Errorf("%s file not found: %s", f.name, f.path)
		} else if err != nil {
			return fmt.Errorf("cannot access %s file %s: %w", f.name, f.path, err)
		}
	}

	// Read beacon rounds from trusted-setup/beacon-rounds.txt
	// File format (simple two-line text file):
	//   Line 1: phase1 beacon round number
	//   Line 2: phase2 beacon round number
	beaconFile := "trusted-setup/beacon-rounds.txt"
	data, err := os.ReadFile(beaconFile)
	if err != nil {
		return fmt.Errorf("cannot read beacon rounds file %s: %w\n(This file should be created during trusted setup initialization)", beaconFile, err)
	}

	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) < 2 {
		return fmt.Errorf("invalid beacon rounds file: expected at least 2 lines, got %d", len(lines))
	}

	phase1Round, err := strconv.ParseUint(strings.TrimSpace(lines[0]), 10, 64)
	if err != nil {
		return fmt.Errorf("invalid phase1 beacon round in %s: %w", beaconFile, err)
	}

	phase2Round, err := strconv.ParseUint(strings.TrimSpace(lines[1]), 10, 64)
	if err != nil {
		return fmt.Errorf("invalid phase2 beacon round in %s: %w", beaconFile, err)
	}

	fmt.Printf("Loaded beacon rounds from %s\n", beaconFile)
	fmt.Printf("  Phase1 beacon round: %d\n", phase1Round)
	fmt.Printf("  Phase2 beacon round: %d\n", phase2Round)

	phase1Beacon, err := drand.RandomnessFromRound(phase1Round)
	if err != nil {
		return fmt.Errorf("phase1 beacon: %w", err)
	}

	phase2Beacon, err := drand.RandomnessFromRound(phase2Round)
	if err != nil {
		return fmt.Errorf("phase2 beacon: %w", err)
	}

	// Print configuration
	fmt.Println(strings.Repeat("=", 60))
	fmt.Println("Key Extraction Configuration")
	fmt.Println(strings.Repeat("=", 60))
	fmt.Printf("Phase1 file:  %s\n", phase1Path)
	fmt.Printf("Phase2 file:  %s\n", phase2Path)
	fmt.Printf("Evals file:   %s\n", evalsPath)
	fmt.Printf("R1CS file:    %s\n", r1csPath)
	if phase1Round != 0 {
		fmt.Printf("Phase1 beacon: drand round %d\n", phase1Round)
	} else {
		fmt.Println("Phase1 beacon: provided hex value")
	}
	if phase2Round != 0 {
		fmt.Printf("Phase2 beacon: drand round %d\n", phase2Round)
	} else {
		fmt.Println("Phase2 beacon: provided hex value")
	}
	fmt.Println(strings.Repeat("=", 60))

	fmt.Println("reading r1cs")
	if _, err := readR1CS(r1csPath); err != nil {
		return err
	}

	phase1File, err := os.Open(phase1Path)
	if err != nil {
		return err
	}
	defer phase1File.Close()
	phase2File, err := os.Open(phase2Path)
	if err != nil {
		return err
	}
	defer phase2File.Close()
	evalsFile, err := os.Open(evalsPath)
	if err != nil {
		return err
	}
	defer evalsFile.Close()
	pkFile, err := os.Create("pk")
	if err != nil {
		return err
	}
	defer pkFile.Close()
	vkFile, err := os.Create("vk")
	if err != nil {
		return err
	}
	defer vkFile.Close()

	fmt.Println("extracting keys")
	pk := bufio.NewWriter(pkFile)
	if err := setup.WriteKeys(phase1File, phase1Beacon, bufio.NewReader(phase2File), bufio.NewReader(evalsFile), phase2Beacon, pk, vkFile); err != nil {
		return fmt.Errorf("extracting keys: %w", err)
	}
	return pk.Flush()
}

// readR1CS reads a circuit and checks that it is over the BLS12-381 scalar field, which gnark does not check.
func readR1CS(path string) (*cs.R1CS, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	r1cs := &cs.R1CS{}
	if _, err := r1cs.ReadFrom(file); err != nil {
		return nil, fmt.Errorf("reading r1cs: %w", err)
	}
	if r1cs.Field().Cmp(ecc.BLS12_381.ScalarField()) != 0 {
		return nil, errors.New("the r1cs is not over the BLS12-381 scalar field")
	}
	// The setup does not read the debug information. With the file buffer it takes 4.5 GB for the SP1 circuit.
	r1cs.DebugInfo, r1cs.MDebug = nil, nil
	debug.FreeOSMemory()
	return r1cs, nil
}

func sol(cCtx *cli.Context) error {
	// sanity check
	if cCtx.Args().Len() != 1 {
		return errors.New("please provide the correct arguments")
	}

	vkPath := cCtx.Args().Get(0)
	vk := &groth16.VerifyingKey{}
	vkFile, err := os.Open(vkPath)
	if err != nil {
		return err
	}
	defer vkFile.Close()
	if _, err := vk.ReadFrom(vkFile); err != nil {
		return fmt.Errorf("reading vk: %w", err)
	}

	solFile, err := os.Create("Groth16Verifier.sol")
	if err != nil {
		return err
	}
	defer solFile.Close()

	err = vk.ExportSolidity(solFile, solidity.WithPragmaVersion("0.8.20"))
	return err
}

func GetS3Service(region string, anonymous bool, uploadUrls ...string) (*s3.S3, error) {
	// Create custom AWS configuration
	config := &aws.Config{
		Region: aws.String(region),
	}

	if anonymous {
		config.Credentials = credentials.AnonymousCredentials
	}

	customEndpoint, exists := os.LookupEnv("CUSTOM_ENDPOINT")

	if exists {
		config.Endpoint = aws.String(customEndpoint)
		config.S3ForcePathStyle = aws.Bool(true)
	} else {
		accelerate := os.Getenv("S3_ACCELERATE") != ""
		// A participant downloads through the endpoint that the moderator signed the upload URLs for.
		for _, url := range uploadUrls {
			accelerate = accelerate || strings.Contains(url, ".s3-accelerate.")
		}
		config.S3UseAccelerate = aws.Bool(accelerate)
	}

	// Create a new AWS session with the custom config
	sess, err := session.NewSession(config)
	if err != nil {
		return nil, err
	}

	// Create S3 service client
	svc := s3.New(sess)
	svc.Retryer = resetRetryer{client.DefaultRetryer{NumMaxRetries: 20, MaxRetryDelay: 20 * time.Second}}

	return svc, nil
}

func Download(svc *s3.S3, objectKey string, bucketName string, reuse bool) (*string, error) {

	filePath := "./trusted-setup/" + objectKey

	// Create the download input parameters
	downloadInput := &s3.GetObjectInput{
		Bucket: aws.String(bucketName),
		Key:    aws.String(objectKey),
		Range:  aws.String("bytes=0-0"),
	}

	// Download the file from S3
	result, err := svc.GetObject(downloadInput)
	// S3 cannot send the first byte of an empty object.
	if failure, ok := err.(awserr.RequestFailure); ok && failure.StatusCode() == http.StatusRequestedRangeNotSatisfiable {
		return &filePath, os.WriteFile(filePath, nil, 0o666)
	}
	if err != nil {
		return nil, err
	}
	defer result.Body.Close()
	size := aws.Int64Value(result.ContentLength)
	if result.ContentRange != nil {
		if _, err := fmt.Sscanf(*result.ContentRange, "bytes 0-0/%d", &size); err != nil {
			return nil, err
		}
	}
	modified := aws.TimeValue(result.LastModified)
	// A finished download has the time of its object, so a later change of the object shows.
	if saved, err := os.Stat(filePath); reuse && err == nil && saved.Size() == size && saved.ModTime().Equal(modified) {
		fmt.Println("Already downloaded")
		return &filePath, nil
	}

	// Create a new file for writing the S3 object contents to
	file, err := os.Create(filePath)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	bar := startProgress(size)
	defer bar.Stop()

	// Write the contents to the local file
	if result.ContentRange == nil {
		// A server that ignores the range has sent the whole object.
		_, err = io.Copy(file, io.TeeReader(result.Body, bar))
	} else {
		parts, ctx := errgroup.WithContext(context.Background())
		parts.SetLimit(downloadConnections)
		for start := int64(0); start < size && ctx.Err() == nil; start += downloadPartSize {
			parts.Go(func() error {
				// A broken connection loses no bytes: the next request asks for the rest of the part.
				for next, end, stalls := start, min(start+downloadPartSize, size), 0; next < end; {
					part, err := svc.GetObjectWithContext(ctx, &s3.GetObjectInput{
						Bucket: downloadInput.Bucket,
						Key:    downloadInput.Key,
						Range:  aws.String(fmt.Sprintf("bytes=%d-%d", next, end-1)),
					})
					if err != nil {
						return err
					}
					saved, err := io.Copy(io.NewOffsetWriter(file, next), io.TeeReader(part.Body, bar))
					part.Body.Close()
					next += saved
					if saved > 0 {
						stalls = 0
					} else if stalls++; stalls == downloadStalls {
						return cmp.Or(err, io.ErrUnexpectedEOF)
					} else {
						time.Sleep(time.Duration(stalls) * time.Second)
					}
				}
				return nil
			})
		}
		err = parts.Wait()
	}
	if err != nil {
		return nil, err
	}
	if err := file.Close(); err != nil {
		return nil, err
	}
	// Where the file system refuses the time, the next run downloads again.
	os.Chtimes(filePath, modified, modified)

	return &filePath, nil
}

func Upload(filePath string, presignedURL string) error {
	file, err := os.Open(filePath)
	if err != nil {
		return err
	}
	defer file.Close()

	fileInfo, err := file.Stat()
	if err != nil {
		return err
	}
	fileSize := fileInfo.Size()

	bar := startProgress(fileSize)
	defer bar.Stop()
	request, err := http.NewRequest(http.MethodPut, presignedURL, io.TeeReader(file, bar))
	if err != nil {
		return err
	}

	request.Header.Set("Content-Type", "application/octet-stream")
	request.ContentLength = fileSize

	client := &http.Client{} // Use the default client or configure one if needed
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()

	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("Upload failed: Status Code: %d", response.StatusCode)
	}

	return nil
}

// The SDK gives up when the server resets a connection, though this tool can send each of its requests again.
type resetRetryer struct{ client.DefaultRetryer }

func (r resetRetryer) ShouldRetry(req *request.Request) bool {
	return r.DefaultRetryer.ShouldRetry(req) || strings.Contains(req.Error.Error(), "connection reset")
}
