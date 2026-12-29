#!/bin/bash
set -e

# Runs all Go tests in the correct order with proper artifact setup.
# Usage: ./scripts/run_go_tests.sh

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD_DIR="$REPO_ROOT/build"

cd "$REPO_ROOT"

echo "=== Cleaning artifacts ==="
rm -rf "$BUILD_DIR"
mkdir -p "$BUILD_DIR/contributions"

echo "=== TestGenerateChallenge ==="
go test -v -run TestGenerateChallenge ./test/

echo "=== TestReadChallenge ==="
go test -v -run TestReadChallenge ./test/

echo "=== TestKzgSrs ==="
go test -v -run TestKzgSrs ./test/

echo "=== TestReadR1CS ==="
go test -v -run TestReadR1CS .

echo "=== TestPhase1ContributionsGoThroughTheBucket ==="
go test -v -run TestPhase1ContributionsGoThroughTheBucket .

echo "=== TestPhase1ContributionThatFailsVerificationIsNotUploaded ==="
go test -v -run TestPhase1ContributionThatFailsVerificationIsNotUploaded .

echo "=== TestDownloadSavesTheWholeObject ==="
go test -v -run TestDownloadSavesTheWholeObject .

echo "=== TestGetS3ServiceUsesTheAcceleratedEndpoint ==="
go test -v -run TestGetS3ServiceUsesTheAcceleratedEndpoint .

echo "=== TestSetupMatchesGnark ==="
go test -v -run 'TestSetupMatchesGnark|TestInitializePhase2' ./test/

echo "=== TestGenerateR1CS ==="
go test -v -run TestGenerateR1CS ./test/

echo "=== TestEndToEnd ==="
go test -v -run TestEndToEnd ./test/

echo "=== TestProveAndVerifyV2 ==="
go test -v -run TestProveAndVerifyV2 ./test/

echo "=== All tests passed ==="
