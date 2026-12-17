package main

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/rand"
	"encoding/xml"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go/aws"
	"github.com/aws/aws-sdk-go/service/s3"
	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16/bls12-381/mpcsetup"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/urfave/cli/v2"
)

func TestReadR1CSAcceptsOnlyBLS12381(t *testing.T) {
	for _, curve := range []ecc.ID{ecc.BN254, ecc.BLS12_381} {
		ccs, err := frontend.Compile(curve.ScalarField(), r1cs.NewBuilder, &squareCircuit{})
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "r1cs")
		file, err := os.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ccs.WriteTo(file); err != nil {
			t.Fatal(err)
		}
		file.Close()

		_, err = readR1CS(path)
		if (err == nil) != (curve == ecc.BLS12_381) {
			t.Errorf("%s: unexpected result %v", curve, err)
		}
	}
}

func TestPhase1ContributionsGoThroughTheBucket(t *testing.T) {
	bucket := newFakeBucket(t)
	t.Setenv("CUSTOM_ENDPOINT", bucket.server.URL)
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")
	t.Chdir(t.TempDir())
	phase1PartSize, downloadPartSize = 1000, 1000

	first := mpcsetup.NewPhase1(8)
	first.Contribute()
	var imported bytes.Buffer
	if _, err := first.WriteTo(&imported); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir("trusted-setup", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("trusted-setup/phase1-0", imported.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}

	if _, err := run(p1u, "ceremony"); err != nil {
		t.Fatal(err)
	}
	urls, err := run(p1p, "ceremony", "2")
	if err != nil {
		t.Fatal(err)
	}
	for i, line := range strings.Split(strings.TrimSpace(urls), "\n") {
		index, urls, _ := strings.Cut(line, ": ")
		if index != strconv.Itoa(i+1) {
			t.Fatalf("contribution %d has the index %q", i+1, index)
		}
		if _, err := run(p1c, append(strings.Fields(urls), "ceremony")...); err != nil {
			t.Fatal(err)
		}
		if _, err := run(p1v, index, "ceremony"); err != nil {
			t.Fatal(err)
		}
	}
	if bucket.mostParts < 2 {
		t.Fatal("no contribution took more than one part")
	}
	if !bucket.together.Load() {
		t.Fatal("the parts of a contribution went up one after the other")
	}

	phases := make([]mpcsetup.Phase1, 3)
	for i := range phases {
		object := bucket.objects[fmt.Sprintf("ceremony/phase1-%d", i)]
		if _, err := phases[i].ReadFrom(bytes.NewReader(object)); err != nil {
			t.Fatal(err)
		}
	}
	if err := phases[0].Verify(&phases[1]); err != nil {
		t.Fatal(err)
	}
	if err := phases[1].Verify(&phases[2]); err != nil {
		t.Fatal(err)
	}

	last := bucket.objects["ceremony/phase1-2"]
	last[len(last)-1] ^= 1
	if _, err := run(p1v, "2", "ceremony"); err == nil {
		t.Fatal("accepted a changed contribution")
	}
}

func TestDownloadSavesTheWholeObject(t *testing.T) {
	downloadPartSize = 1000
	t.Chdir(t.TempDir())
	if err := os.Mkdir("trusted-setup", 0o755); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		size         int
		ignoreRanges bool
		resets, cuts int32
		gets         int
		lastRange    string
	}{
		"in several parts":                   {size: 2500, gets: 4},
		"in one part":                        {size: 1000, gets: 2, lastRange: "bytes=0-999"},
		"of no bytes":                        {size: 0, gets: 1},
		"from a server that ignores ranges":  {size: 2500, ignoreRanges: true, gets: 1},
		"after three resets of a connection": {size: 2500, resets: 3, gets: 4},
		"after five cuts in one part":        {size: 700, cuts: 5, gets: 7, lastRange: "bytes=678-699"},
	} {
		t.Run(name, func(t *testing.T) {
			bucket := newFakeBucket(t)
			bucket.ignoreRanges = c.ignoreRanges
			bucket.resets.Store(c.resets)
			bucket.cuts.Store(c.cuts)
			bucket.objects["ceremony/object"] = make([]byte, c.size)
			rand.Read(bucket.objects["ceremony/object"])
			t.Setenv("CUSTOM_ENDPOINT", bucket.server.URL)
			svc, err := GetS3Service(Region, true)
			if err != nil {
				t.Fatal(err)
			}
			path, err := Download(svc, "object", "ceremony")
			if err != nil {
				t.Fatal(err)
			}
			saved, err := os.ReadFile(*path)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(saved, bucket.objects["ceremony/object"]) {
				t.Fatalf("saved %d bytes that differ from the object", len(saved))
			}
			if bucket.gets != c.gets {
				t.Fatalf("asked the bucket %d times, not %d times", bucket.gets, c.gets)
			}
			if c.lastRange != "" && bucket.lastRange != c.lastRange {
				t.Fatalf("asked the bucket last for %s, not for %s", bucket.lastRange, c.lastRange)
			}
		})
	}
}

func TestSendRepeatsABrokenRequest(t *testing.T) {
	for name, c := range map[string]struct {
		resets   int32
		refusal  string
		requests int32
		fails    bool
	}{
		"after two resets of the connection": {resets: 2, requests: 3},
		"after an error of the server":       {refusal: "503 SlowDown", requests: 2},
		"after a timeout of the server":      {refusal: "400 RequestTimeout", requests: 2},
		"not after a refusal":                {refusal: "403 AccessDenied", requests: 1, fails: true},
		"not without end":                    {resets: uploadAttempts, requests: uploadAttempts, fails: true},
	} {
		t.Run(name, func(t *testing.T) {
			bucket := newFakeBucket(t)
			bucket.resets.Store(c.resets)
			bucket.refusal = c.refusal
			file := make([]byte, 2500)
			rand.Read(file)
			bar := &progress{}
			tag, err := send(context.Background(), bucket.server.URL+"/ceremony/object", "", bytes.NewReader(file), 700, 1000, bar)
			if (err != nil) != c.fails {
				t.Fatalf("unexpected result %v", err)
			}
			if requests := bucket.requests.Load(); requests != c.requests {
				t.Fatalf("asked the bucket %d times, not %d times", requests, c.requests)
			}
			if c.fails {
				return
			}
			if !bytes.Equal(bucket.objects["ceremony/object"], file[700:1700]) {
				t.Fatal("the bucket holds other bytes than the part")
			}
			if tag != etag(file[700:1700]) {
				t.Fatalf("returned the tag %s of other bytes", tag)
			}
			if done := bar.done.Load(); done != 1000 {
				t.Fatalf("the bar shows %d bytes, not 1000", done)
			}
		})
	}
}

func TestGetS3ServiceUsesTheAcceleratedEndpoint(t *testing.T) {
	regular, accelerated := "ceremony.s3.us-west-1.amazonaws.com", "ceremony.s3-accelerate.amazonaws.com"
	for name, c := range map[string]struct {
		variable, endpoint, uploadHost, host string
	}{
		"not by default":                  {"", "", "", regular},
		"with the variable S3_ACCELERATE": {"1", "", "", accelerated},
		"for an accelerated upload URL":   {"", "", accelerated, accelerated},
		"not for a regular upload URL":    {"", "", regular, regular},
		"not with a custom endpoint":      {"1", "http://localhost:9000", accelerated, "localhost:9000"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("S3_ACCELERATE", c.variable)
			if c.endpoint != "" {
				t.Setenv("CUSTOM_ENDPOINT", c.endpoint)
			}
			svc, err := GetS3Service(Region, true, "https://"+c.uploadHost+"/phase1-1?uploadId=1")
			if err != nil {
				t.Fatal(err)
			}
			request, _ := svc.GetObjectRequest(&s3.GetObjectInput{Bucket: aws.String("ceremony"), Key: aws.String("phase1-0")})
			if err := request.Build(); err != nil {
				t.Fatal(err)
			}
			if request.HTTPRequest.URL.Host != c.host {
				t.Fatalf("asks %s, not %s", request.HTTPRequest.URL.Host, c.host)
			}
		})
	}
}

type squareCircuit struct {
	X, Y frontend.Variable
}

func (c *squareCircuit) Define(api frontend.API) error {
	api.AssertIsEqual(api.Mul(c.X, c.X), c.Y)
	return nil
}

func run(action cli.ActionFunc, args ...string) (string, error) {
	set := flag.NewFlagSet("", flag.ContinueOnError)
	if err := set.Parse(args); err != nil {
		return "", err
	}
	output, err := os.CreateTemp("", "stdout")
	if err != nil {
		return "", err
	}
	defer os.Remove(output.Name())
	defer output.Close()
	stdout := os.Stdout
	os.Stdout = output
	err = action(cli.NewContext(nil, set, nil))
	os.Stdout = stdout
	printed, _ := os.ReadFile(output.Name())
	return string(printed), err
}

type fakeBucket struct {
	server       *httptest.Server
	mutex        sync.Mutex
	objects      map[string][]byte
	uploads      map[string]map[int][]byte
	started      int
	mostParts    int
	gets         int
	ignoreRanges bool
	sending      atomic.Int32
	together     atomic.Bool
	resets, cuts atomic.Int32
	lastRange    string
	requests     atomic.Int32
	refusal      string
}

func newFakeBucket(t *testing.T) *fakeBucket {
	bucket := &fakeBucket{objects: map[string][]byte{}, uploads: map[string]map[int][]byte{}}
	bucket.server = httptest.NewServer(bucket)
	t.Cleanup(bucket.server.Close)
	uploadPause = time.Millisecond
	return bucket
}

func (b *fakeBucket) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	key := strings.TrimPrefix(r.URL.Path, "/")
	bucketName, objectKey, _ := strings.Cut(key, "/")
	query := r.URL.Query()
	id := query.Get("uploadId")
	body, _ := io.ReadAll(r.Body)
	b.requests.Add(1)
	if b.resets.Add(-1) >= 0 {
		connection, _, _ := w.(http.Hijacker).Hijack()
		connection.(*net.TCPConn).SetLinger(0)
		connection.Close()
		return
	}
	if r.Method == http.MethodGet && r.Header.Get("Range") != "bytes=0-0" && b.cuts.Add(-1) >= 0 {
		w = cutWriter{w}
	}
	if query.Has("partNumber") {
		if b.sending.Add(1) > 1 {
			b.together.Store(true)
		}
		defer b.sending.Add(-1)
		for wait := 0; wait < 1000 && !b.together.Load(); wait++ {
			time.Sleep(time.Millisecond)
		}
	}
	b.mutex.Lock()
	defer b.mutex.Unlock()
	switch {
	case b.refusal != "":
		status, code, _ := strings.Cut(b.refusal, " ")
		b.refusal = ""
		number, _ := strconv.Atoi(status)
		http.Error(w, "<Error><Code>"+code+"</Code></Error>", number)
	case r.Method == http.MethodGet:
		object, ok := b.objects[key]
		if !ok {
			http.Error(w, "<Error><Code>NoSuchKey</Code><Message>The specified key does not exist.</Message></Error>", http.StatusNotFound)
			return
		}
		b.gets++
		b.lastRange = r.Header.Get("Range")
		if b.ignoreRanges {
			r.Header.Del("Range")
		}
		if len(object) == 0 && r.Header.Get("Range") != "" {
			http.Error(w, "<Error><Code>InvalidRange</Code><Message>The requested range is not satisfiable</Message></Error>", http.StatusRequestedRangeNotSatisfiable)
			return
		}
		http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(object))
	case r.Method == http.MethodPut && query.Has("partNumber"):
		parts, ok := b.uploads[id]
		if !ok {
			http.Error(w, "<Error><Code>NoSuchUpload</Code><Message>The specified upload does not exist.</Message></Error>", http.StatusNotFound)
			return
		}
		number, _ := strconv.Atoi(query.Get("partNumber"))
		parts[number] = body
		w.Header().Set("ETag", etag(body))
	case r.Method == http.MethodPut:
		b.objects[key] = body
		w.Header().Set("ETag", etag(body))
	case r.Method == http.MethodPost && query.Has("uploads"):
		b.started++
		id = strconv.Itoa(b.started)
		b.uploads[id] = map[int][]byte{}
		fmt.Fprintf(w, "<InitiateMultipartUploadResult><Bucket>%s</Bucket><Key>%s</Key><UploadId>%s</UploadId></InitiateMultipartUploadResult>", bucketName, objectKey, id)
	case r.Method == http.MethodPost && query.Has("uploadId"):
		var request struct {
			XMLName xml.Name `xml:"CompleteMultipartUpload"`
			Part    []struct {
				PartNumber int
				ETag       string
			}
		}
		parts, ok := b.uploads[id]
		valid := ok && xml.Unmarshal(body, &request) == nil && len(request.Part) == len(parts)
		var object []byte
		for i, part := range request.Part {
			valid = valid && part.PartNumber == i+1 && part.ETag == etag(parts[i+1])
			object = append(object, parts[i+1]...)
		}
		if !valid {
			http.Error(w, "<Error><Code>InvalidPart</Code><Message>One or more of the specified parts could not be found.</Message></Error>", http.StatusBadRequest)
			return
		}
		delete(b.uploads, id)
		b.objects[key] = object
		b.mostParts = max(b.mostParts, len(parts))
		fmt.Fprintf(w, "<CompleteMultipartUploadResult><Location>%s/%s</Location><Bucket>%s</Bucket><Key>%s</Key><ETag>%s</ETag></CompleteMultipartUploadResult>", b.server.URL, key, bucketName, objectKey, etag(object))
	}
}

func etag(body []byte) string {
	return fmt.Sprintf("%q", fmt.Sprintf("%x", md5.Sum(body)))
}

type cutWriter struct{ http.ResponseWriter }

func (c cutWriter) Write(p []byte) (int, error) {
	c.ResponseWriter.Write(p[:len(p)/2])
	c.ResponseWriter.(http.Flusher).Flush()
	panic(http.ErrAbortHandler)
}
