# Practical guide for running a trusted setup ceremony for SP1 Groth16 Circuit.

## Prerequisites

- Go 1.26+
- Docker and docker-compose (for the e2e test)
- Python 3.10+ and [uv](https://github.com/astral-sh/uv) (for the e2e test)
- **Drand beacons**: Tests use hardcoded drand beacon rounds for deterministic, reproducible key generation
- A clone of sp1. Last tested on (this commit)[https://github.com/succinctlabs/sp1/tree/4ebae9b7e5b5f7aa326f8c6a6b1a7d94f97247b3]. Make sure you can build sp1 from source.

## Build the circuit

The PLONK circuit needs a KZG SRS. This tool extracts it from the `challenge_19` file of the phase 1 ceremony. The [README](README.md) says where to download that file and how to check its hash. From this repo root, run

```bash
go build
./semaphore-gnark-11 srs <challenge-path> 33554435 srs.bin
```

`33554435` is 2^25 + 3. gnark needs 3 more G1 points than the size of the PLONK domain, which is 2^25.

From the sp1 repo root, run

```bash
cd crates/prover
make build-circuits PLONK_SRS=<path-to-srs.bin>
```

This will generate the circuit files in `crates/prover/build/groth16`.

## Start the trusted setup ceremony.

From this repo root, first make sure `build` and `trusted-setup` are cleared. Then run:

```bash
bash scripts/create-public-s3-bucket.sh <bucket-name>
go build
python3 scripts/initialize_trusted_setup.py --bucket-name <bucket-name> --challenge-path <challenge-path> --circuit-path <circuit-path>/groth16_circuit.bin --contribution-count <num-contributors> --phase1-beacon-round <first-beacon-round> --phase2-beacon-round <last-beacon-round>
```

where:
- `<bucket-name>` is the name of the S3 bucket to use for the ceremony.
- `<challenge-path>` is the path to the `challenge_19` file of the phase 1 ceremony. The [README](README.md) says where to download it. The script checks its hash.
- `<circuit-path>` is the path to the circuit file generated in the previous step. It's `<sp1-repo-root>/crates/prover/build/groth16_circuit.bin`.
- `<num-contributors>` is the number of contributors to the ceremony.
- `<first-beacon-round>` is the drand beacon round to use for phase 1 randomness.
- `<last-beacon-round>` is the drand beacon round to use for phase 2 randomness (used during finalization).

`go build -tags cuda` (with the CUDA toolkit) or, on macOS, `go build -tags metal` runs the slowest parts of `p2n` on the GPU.

For the SP1 circuit, each command needs at most 11 GB of memory. The Metal build of `p2n` needs 18 GB, because the GPU shares the memory.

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
