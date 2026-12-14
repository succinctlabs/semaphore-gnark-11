package main

import (
	"bytes"
	"crypto/md5"
	"encoding/xml"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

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
	phase1PartSize = 1000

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
	server    *httptest.Server
	objects   map[string][]byte
	uploads   map[string]map[int][]byte
	started   int
	mostParts int
}

func newFakeBucket(t *testing.T) *fakeBucket {
	bucket := &fakeBucket{objects: map[string][]byte{}, uploads: map[string]map[int][]byte{}}
	bucket.server = httptest.NewServer(bucket)
	t.Cleanup(bucket.server.Close)
	return bucket
}

func (b *fakeBucket) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	key := strings.TrimPrefix(r.URL.Path, "/")
	bucketName, objectKey, _ := strings.Cut(key, "/")
	query := r.URL.Query()
	id := query.Get("uploadId")
	body, _ := io.ReadAll(r.Body)
	switch {
	case r.Method == http.MethodGet:
		object, ok := b.objects[key]
		if !ok {
			http.Error(w, "<Error><Code>NoSuchKey</Code><Message>The specified key does not exist.</Message></Error>", http.StatusNotFound)
			return
		}
		w.Write(object)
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
