# Practical guide for running a trusted setup ceremony for SP1 Groth16 Circuit.

## Prerequisites

- Go 1.26+
- Docker and docker-compose (for the e2e test)
- Python 3.10+ and [uv](https://github.com/astral-sh/uv) (for the e2e test)
- **Drand beacons**: Tests use hardcoded drand beacon rounds for deterministic, reproducible key generation
- A clone of sp1. Last tested on (this commit)[https://github.com/succinctlabs/sp1/tree/4ebae9b7e5b5f7aa326f8c6a6b1a7d94f97247b3]. Make sure you can build sp1 from source.

## Phase 1

Phase 1 starts from the `challenge_19` file of the Filecoin ceremony. The [README](README.md) says where to download that file and how to check its hash. From this repo root, run

```bash
go build
mkdir trusted-setup
./semaphore-gnark-11 p1i <challenge-path> 25 trusted-setup/phase1-0
```

`25` makes a phase 1 for circuits of up to 2^25 constraints. It holds the first 2^26 - 1 powers of tau in G1 and the first 2^25 in G2. The PLONK SRS and the Groth16 circuit need no more, and the file takes 9.7 GB. `sha256sum trusted-setup/phase1-0` must print `8b7838f0f26e108395a028db9be59147f26bfba988ed6e6649ba0ee4fff3b89f`.

Create the S3 bucket of the ceremony, upload the file and generate the messages for the participants:

```bash
bash scripts/create-public-s3-bucket.sh <bucket-name>
python3 scripts/initialize_phase1.py --bucket-name <bucket-name> --contribution-count <num-contributors>
```

This writes one message for each participant to `trusted-setup/messages`. Send them to the participants. The participants run their commands one after the other: each command downloads the contribution before it from the bucket and uploads its own. The presigned URLs in the messages are valid for 7 days.

Participants far from `us-west-1` download and upload faster through [S3 Transfer Acceleration](https://docs.aws.amazon.com/AmazonS3/latest/userguide/transfer-acceleration.html). AWS charges for each gigabyte that goes through it. To use it, enable it on the bucket, and set `S3_ACCELERATE=1` when you generate the messages:

```bash
aws s3api put-bucket-accelerate-configuration --bucket <bucket-name> --accelerate-configuration Status=Enabled
S3_ACCELERATE=1 python3 scripts/initialize_phase1.py --bucket-name <bucket-name> --contribution-count <num-contributors>
```

The presigned URLs then point to the accelerated endpoint, and the command of the participant downloads through that endpoint too. `S3_ACCELERATE=1` does the same for every other command, such as `p1v`. Phase 2 works the same way.

Verify each contribution. The first one has the index 1:

```bash
./semaphore-gnark-11 p1v 1 <bucket-name>
```

`p1v` downloads the files to `trusted-setup`. Keep them there, and copy the last contribution to `trusted-setup/phase1`.

A participant can upload only once with the URLs of a message. If `p1v` rejects a contribution, or the URLs expire, run the script again. Send the new messages to all participants who still have to contribute. After a rejected contribution, that is its participant and all participants after them.

## Build the circuit

The PLONK circuit needs a KZG SRS. This tool extracts it from phase 1:

```bash
./semaphore-gnark-11 srs trusted-setup/phase1 33554435 srs.bin
```

`33554435` is 2^25 + 3. gnark needs 3 more G1 points than the size of the PLONK domain, which is 2^25.

From the sp1 repo root, run

```bash
cd crates/prover
make build-circuits PLONK_SRS=<path-to-srs.bin>
```

This will generate the circuit files in `crates/prover/build/groth16`.

## Start the trusted setup ceremony.

From this repo root, first make sure `build` is cleared and `trusted-setup` holds only the phase 1 files. Then run:

```bash
go build
python3 scripts/initialize_trusted_setup.py --bucket-name <bucket-name> --circuit-path <circuit-path>/groth16_circuit.bin --contribution-count <num-contributors> --phase1-beacon-round <first-beacon-round> --phase2-beacon-round <last-beacon-round>
```

where:
- `<bucket-name>` is the S3 bucket of phase 1.
- `<circuit-path>` is the path to the circuit file generated in the previous step. It's `<sp1-repo-root>/crates/prover/build/groth16_circuit.bin`.
- `<num-contributors>` is the number of contributors to the ceremony.
- `<first-beacon-round>` is the drand beacon round to use for phase 1 randomness.
- `<last-beacon-round>` is the drand beacon round to use for phase 2 randomness (used during finalization).

`go build -tags cuda` (with the CUDA toolkit) or, on macOS, `go build -tags metal` runs the slowest parts of `p2n` on the GPU.

For the SP1 circuit, each command needs at most 11 GB of memory. The Metal build of `p2n` needs 17 GB, because the GPU shares the memory.

**Important**: The beacon rounds are saved to `trusted-setup/beacon-rounds.txt` for reproducibility. This ensures that the proving keys can be fully reproduced from the artifacts in the `trusted-setup` directory.

This script will output some messages in `trusted-setup/messages` directory. Send them to the people you want to contribute to the ceremony.

## Ceremony rounds

1. Wait for the first contribution to be uploaded to the S3 bucket.
2. Verify it with this
`./semaphore-gnark-11 p2v 0 <bucket-name>`
Repeat this step for each contribution.

## Finalize the ceremony

1. Run the finalization script:
```bash
bash scripts/finalize.sh <circuit-path>
```

This will:
- Read the beacon rounds from `trusted-setup/beacon-rounds.txt` (created during initialization)
- Generate the proving and verifying keys
- Create the Solidity verifier
- Archive the trusted-setup directory

Then finish up by uploading everything into the s3 bucket. Scripts are in sp1/crates/prover
