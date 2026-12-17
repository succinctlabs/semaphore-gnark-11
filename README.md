# Guide to the Succinct Trusted Setup Contribution Ceremony

This tool allows users to run an MPC ceremony for generating the proving and verifying keys for the Groth16/PLONK circuits used by Succinct [SP1](https://docs.succinct.xyz/docs/sp1/introduction).

This repo is adapted from Worldcoin's [Semaphore Merkle Tree Batcher](http://github.com/worldcoin/semaphore-mtb/).

## Reasoning behind a custom trusted setup

Each groth16 proof of a circuit requires a trusted setup that has 2 parts: a phase 1 which is also known as a "Powers of Tau ceremony" which is universal (the same one can be used for any circuit) and a phase2 which is circuit-specific, meaning that you need to a separate phase2 for every single circuit. In order to create an SRS to generate verifying keys for SMTB we would like many different members from different organizations to participate in the phase 2 of the trusted setup.

For the phase 1 we will be reusing the setup done by the joint effort of many community members, it is a powers of tau ceremony over BLS12-381 with 19 different contributions that was run for the Filecoin launch ([more info here](https://github.com/arielgabizon/perpetualpowersoftau)). Its output is the 77 GB file `challenge_19`, which can be downloaded from [Filecoin](https://trusted-setup.filecoin.io/phase1/challenge_19) or from [Avail's mirror](https://srs.availproject.org/challenge_19). The output of `b2sum challenge_19` must be the hash of the `new_challenge` file in the [attestation of the last contribution](https://github.com/arielgabizon/perpetualpowersoftau/tree/master/0018_GolemFactory_response). Our participants add their own contributions to a part of that output: the first 2^26 - 1 powers of tau in G1 and the first 2^25 in G2. The SP1 circuits need no more.

## Pre-requisites

1. Install git https://github.com/git-guides/install-git
2. Install Go https://go.dev/doc/install
3. Minimum RAM requirement is 16GB

## For ceremony participants.

In the phase 2, participants add randomness to make the setup specific to the actual circuit, creating the final proving and verification keys needed for SP1. To add your contribution to the phase 2, follow the steps below:

### Clone the repository and compile the program

```bash
git clone https://github.com/succinctlabs/semaphore-gnark-11.git
cd semaphore-gnark-11
go build
mkdir trusted-setup
```

### Run the contribution program to add your contribution

You will need two pieces of information provided by the coordinator:

* A Presigned URL: This is a special, temporary URL that grants permission to upload your contribution. It will look like a long web address.
* The S3 Bucket Name: The name of the cloud storage bucket where the ceremony files are stored.

Once you have received these 2 pieces of information, you can run the program below:

```bash
# Make sure to add quotes around the presigned URL to avoid `&` character in the URL being interpreted by your shell
# The command below can take around 10-20 minutes to complete
./semaphore-gnark-11 p2c "<presignedUrl>" <bucketName>
```

The output should look like this:

```
Downloading previous contribution: phase2-0
Generating contribution
Uploading contribution: phase2-1
Contribution successful!
Once your contribution has been verified by the coordinator, you can attest for it on social media, providing the following info:
 - Contribution URL: https://succinct-sp1-dev.s3.us-east-2.amazonaws.com/phase2-1
 - Contribution Hash: db0fbfa74ace3839c07d63041355754131dbfaececfbf64638f51e693455de8d
```

In a terminal, the program also shows a progress bar under the download and the upload, and the time that the contribution has taken so far.

If the program stops with an error, run the same command again. It keeps a finished download and a finished contribution, so it continues with the step that failed.

Then you can inform the coordinator that you have added your contribution, by providing them with the hash returned by the program, so they can verify it.

Once the coordinator has verified your contribution, you can publish an attestation for it on social media, specifying the URL and hash of your contribution.

### Verifying your contribution

If you want, you can verify any contribution given its index. Run the following command:

```bash
./semaphore-gnark-11 p2v <index> <bucketName>
```

The output should look like this:

```
Downloading current contribution: phase2-1
Downloading phase2
Verifying contribution with hash: db0fbfa74ace3839c07d63041355754131dbfaececfbf64638f51e693455de8d
Ok!
```

## For phase 1 participants

Phase 1 comes before phase 2 and works the same way. The coordinator sends you a command with three presigned URLs and the bucket name. Compile the program as above, then run that command:

```bash
# Keep the quotes around each presigned URL
./semaphore-gnark-11 p1c "<presignedUrl>" "<presignedUrl>" "<presignedUrl>" <bucketName>
```

The program downloads the contribution before yours, adds your contribution and uploads the result. Each of the two files takes 9.7 GB, so you need 20 GB of free disk space. The contribution takes about 30 minutes on a CPU with 14 cores. In a terminal, each of the three steps shows a progress bar. `go build -tags cuda` (with the CUDA toolkit) or, on macOS, `go build -tags metal` makes it faster. If the program stops with an error, run the same command again: it continues with the step that failed.

The program prints the URL and the hash of your contribution. Give the hash to the coordinator, as for phase 2. You can verify any contribution given its index:

```bash
./semaphore-gnark-11 p1v <index> <bucketName>
```

## Testing

### Requirements

- Go 1.26+
- Docker and docker-compose (for the e2e test)
- Python 3.10+ and [uv](https://github.com/astral-sh/uv) (for the e2e test)
- **Drand beacons**: Tests use hardcoded drand beacon rounds for deterministic, reproducible key generation

### Unit tests (Go)

The Go test suite runs the trusted setup pipeline in-process (no S3, no Docker). It uses hardcoded drand beacon values for Phase1 and Phase2 sealing. A script handles artifact cleanup, generating a small challenge file, and running the tests in the correct order:

```bash
./scripts/run_go_tests.sh
```

The tests will fetch randomness from drand quicknet mainnet for the specified rounds.

### E2E test (Python)

The e2e test exercises the full deployment pipeline — builds the CLI binary, starts a local Minio (S3) instance, runs contributions via presigned URLs, verifies them, extracts keys with drand beacons, and generates a proof:

```bash
cd scripts
uv pip install -r requirements.txt
python3 e2e_test.py
```

This test uses drand rounds 1000 (Phase1 beacon) and 2000 (Phase2 beacon) for deterministic key extraction. The test clears `build/` and `trusted-setup/` at the start of each run.

## Reproducing keys from trusted setup transcript

The v6.0.0 keys are on BN254. Reproduce them with the last BN254 version of this tool, `git checkout 6d6ebc3`.

Run the following commands. The trusted setup transcript is very big, so make sure you have a stable internet connection.

```bash
# Download the trusted setup transcript
curl "https://sp1-circuits.s3-us-east-2.amazonaws.com/v6.0.0-trusted-setup.tar.gz" -o trusted-setup.tar.gz

# Extract trusted setup transcript.
tar -xzf trusted-setup.tar.gz

# Build the binary.
go build

# Generate keys. They are outputted to the files `pk` and `vk` in the root directory.
./semaphore-gnark-11 key trusted-setup/phase1 trusted-setup/phase2-11 trusted-setup/evals /path/to/circuit/groth16_circuit.bin powersOfTau28_hez_final_24.ptau
```

## Acknowledgements

This repository is a fork of the [zkbnb-setup](https://github.com/bnb-chain/zkbnb-setup/) repository. We would like to thank the authors of the original repository for their work as this project is a slight tweak of the original work to fit our needs.

We appreciate the community efforts to generate [a good universal SRS](https://github.com/arielgabizon/perpetualpowersoftau) for everyone's benefit to use and for the [iden3 team for building [snarkjs](https://github.com/iden3/snarkjs).

Also a special thank you to [Kobi Gurkan](https://twitter.com/kobigurk) for his contributions to the [ptau-deserialzier](https://github.com/worldcoin/ptau-deserializer) tool and his advice on the trusted setup process.
