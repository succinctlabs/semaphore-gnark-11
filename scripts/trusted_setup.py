#!/usr/bin/env python3
"""
Shared logic for trusted setup scripts.
"""

import os
import subprocess
from pathlib import Path

# Paths
REPO_ROOT = Path(__file__).parent.parent
BINARY = REPO_ROOT / "semaphore-gnark-11"

MESSAGE_TEMPLATE = """Hey, you have been chosen to perform contribution #{index} to {ceremony}!

```bash
git clone https://github.com/succinctlabs/semaphore-gnark-11.git
cd semaphore-gnark-11
go build
mkdir trusted-setup

./semaphore-gnark-11 {command}
```

Don't hesitate if you have any questions.
"""


def run_cmd(
    cmd: list[str],
    cwd: Path | None = None,
    capture_output: bool = False,
    env: dict | None = None,
) -> subprocess.CompletedProcess:
    """Run a command and check for errors."""
    print(f"Running: {' '.join(cmd)}")

    # Merge with current environment if env provided
    run_env = None
    if env:
        run_env = os.environ.copy()
        run_env.update(env)

    result = subprocess.run(cmd, cwd=cwd, capture_output=capture_output, text=True, env=run_env)
    if result.returncode != 0:
        if capture_output:
            print(f"STDOUT: {result.stdout}")
            print(f"STDERR: {result.stderr}")
        raise RuntimeError(f"Command failed with exit code {result.returncode}")
    if not capture_output and result.stdout:
        print(result.stdout)
    return result


def generate_challenge(challenge_path: Path) -> None:
    """Generate a small Powers of Tau challenge file by running the Go test."""
    if challenge_path.exists():
        print(f"Challenge file already exists: {challenge_path}")
        return

    print("Generating a test challenge file...")
    run_cmd(["go", "test", "-v", "-run", "TestGenerateChallenge", "./test/"], cwd=REPO_ROOT)


def build_binary(force: bool = False) -> None:
    """Build the Go binary if not present (or force rebuild)."""
    if BINARY.exists() and not force:
        print(f"Binary already exists: {BINARY}")
        return

    print("Building Go binary...")
    run_cmd(["go", "build"], cwd=REPO_ROOT)
    if not BINARY.exists():
        raise RuntimeError(f"Binary not found after build: {BINARY}")


def generate_r1cs(r1cs_path: Path) -> None:
    """Generate the R1CS file by running the Go test."""
    if r1cs_path.exists():
        print(f"R1CS file already exists: {r1cs_path}")
        return

    print("Generating R1CS from MiMC circuit...")
    run_cmd(["go", "test", "-v", "-run", "TestGenerateR1CS", "./test/"], cwd=REPO_ROOT)


def phase1_import(challenge_path: Path, log2: int, phase1_path: Path, env: dict | None = None) -> None:
    """Import the first 2^log2 powers of phase1 from a challenge file."""
    if phase1_path.exists():
        print(f"Phase1 already exists: {phase1_path}")
        return

    print("Importing phase1 from the challenge file...")
    run_cmd([str(BINARY), "p1i", str(challenge_path), str(log2), str(phase1_path)], env=env)


def phase1_upload(bucket_name: str, env: dict | None = None) -> None:
    """Upload ./trusted-setup/phase1-0 to S3."""
    print(f"Uploading phase1 to S3 bucket: {bucket_name}...")
    run_cmd([str(BINARY), "p1u", bucket_name], cwd=REPO_ROOT, env=env)


def generate_phase1_urls(bucket_name: str, count: int, env: dict | None = None) -> list[tuple[int, list[str]]]:
    """Start the phase1 uploads and parse the presigned URLs of each contribution."""
    print(f"Generating presigned URLs for {count} phase1 contributions...")
    result = run_cmd([str(BINARY), "p1p", bucket_name, str(count)], cwd=REPO_ROOT, capture_output=True, env=env)

    urls = []
    for line in result.stdout.strip().split("\n"):
        # Format: "1: https://... https://... https://..."
        index_str, contribution_urls = line.split(": ", 1)
        urls.append((int(index_str), contribution_urls.split(" ")))

    return urls


def phase1_contribute(presigned_urls: list[str], bucket_name: str, env: dict | None = None) -> None:
    """Make a phase1 contribution in ./trusted-setup."""
    print("Contributing to phase1...")
    run_cmd([str(BINARY), "p1c", *presigned_urls, bucket_name], cwd=REPO_ROOT, env=env)


def phase1_verify(index: int, bucket_name: str, env: dict | None = None) -> None:
    """Verify a phase1 contribution in ./trusted-setup."""
    print(f"Verifying phase1 contribution {index}...")
    run_cmd([str(BINARY), "p1v", str(index), bucket_name], cwd=REPO_ROOT, env=env)


def phase2_init(
    phase1_path: Path,
    circuit_path: Path,
    phase2_path: Path,
    evals_path: Path,
    beacon_round: int,
    env: dict | None = None,
) -> None:
    """Initialize phase2."""
    if phase2_path.exists():
        print(f"Phase2 already exists: {phase2_path}")
        return

    if beacon_round <= 0:
        raise ValueError("beacon_round must be set to a positive drand round")

    print("Initializing phase2...")
    cmd = [str(BINARY), "p2n"]
    cmd.extend(["--beacon-round", str(beacon_round)])
    cmd.extend([
        str(phase1_path),
        str(circuit_path),
        str(phase2_path),
        str(evals_path),
    ])
    run_cmd(cmd, env=env)


def phase2_upload(bucket_name: str, env: dict | None = None) -> None:
    """Upload initial phase2 to S3.

    Note: p2u hardcodes path ./trusted-setup/phase2, so must run from repo root.
    """
    print(f"Uploading phase2 to S3 bucket: {bucket_name}...")
    run_cmd([str(BINARY), "p2u", bucket_name], cwd=REPO_ROOT, env=env)


def generate_presigned_urls(bucket_name: str, count: int, env: dict | None = None) -> list[tuple[int, str]]:
    """Generate presigned URLs and parse the output."""
    print(f"Generating {count} presigned URLs...")
    result = run_cmd([str(BINARY), "presigned", bucket_name, str(count)], capture_output=True, env=env)

    urls = []
    for line in result.stdout.strip().split("\n"):
        if not line:
            continue
        # Format: "0: https://..."
        index_str, url = line.split(": ", 1)
        urls.append((int(index_str), url))

    return urls


def phase2_contribute(presigned_url: str, bucket_name: str, env: dict | None = None) -> str:
    """Make a phase2 contribution. Returns the contribution hash.

    Note: p2c uses relative paths ./trusted-setup/, so must run from repo root.
    """
    print(f"Making contribution...")
    result = run_cmd([str(BINARY), "p2c", presigned_url, bucket_name], cwd=REPO_ROOT, capture_output=True, env=env)

    # Parse the contribution hash from output
    # Output contains: " - Contribution Hash: <hash>"
    for line in result.stdout.split("\n"):
        if "Contribution Hash:" in line:
            return line.split(":")[-1].strip()

    print(result.stdout)
    raise RuntimeError("Could not find contribution hash in output")


def phase2_verify(index: int, bucket_name: str, env: dict | None = None) -> None:
    """Verify a phase2 contribution.

    Note: p2v uses relative paths ./trusted-setup/, so must run from repo root.
    """
    print(f"Verifying contribution {index}...")
    run_cmd([str(BINARY), "p2v", str(index), bucket_name], cwd=REPO_ROOT, env=env)


def save_beacon_rounds(
    trusted_setup_dir: Path,
    phase1_beacon_round: int,
    phase2_beacon_round: int,
) -> None:
    """Save beacon rounds to a file for the Go binary's key command.

    File format: Line 1 = phase1 beacon round, Line 2 = phase2 beacon round.
    """
    beacon_rounds_path = trusted_setup_dir / "beacon-rounds.txt"
    with open(beacon_rounds_path, "w") as f:
        f.write(f"{phase1_beacon_round}\n")
        f.write(f"{phase2_beacon_round}\n")
    print(f"Saved beacon rounds to: {beacon_rounds_path}")


def extract_keys(
    phase1_path: Path,
    phase2_path: Path,
    evals_path: Path,
    circuit_path: Path,
    env: dict | None = None,
) -> None:
    """Extract proving and verifying keys.

    Keys are output to current working directory (pk, vk files).
    """
    print("Extracting keys...")
    cmd = [str(BINARY), "key"]
    cmd.extend([
        str(phase1_path),
        str(phase2_path),
        str(evals_path),
        str(circuit_path),
    ])
    run_cmd(cmd, cwd=REPO_ROOT, env=env)


def generate_messages(bucket_name: str, urls: list[tuple[int, str]], messages_dir: Path) -> None:
    """Generate contributor message files.

    URL index 0 is for first contributor (uploads phase2-0, downloads phase2)
    URL index 1 is for second contributor (uploads phase2-1, downloads phase2-0)
    etc.
    """
    messages_dir.mkdir(parents=True, exist_ok=True)

    for index, url in urls:
        # Contributor number is index + 1 (1-indexed for human readability)
        contributor_num = index + 1
        msg_path = messages_dir / f"msg{contributor_num}.txt"
        msg_content = MESSAGE_TEMPLATE.format(
            index=contributor_num,
            ceremony="the trusted setup",
            command=f'p2c "{url}" {bucket_name}',
        )
        msg_path.write_text(msg_content)
        print(f"Created: {msg_path}")


def generate_phase1_messages(bucket_name: str, urls: list[tuple[int, list[str]]], messages_dir: Path) -> None:
    """Generate the message file of each phase1 contributor."""
    messages_dir.mkdir(parents=True, exist_ok=True)

    for index, contribution_urls in urls:
        msg_path = messages_dir / f"phase1-msg{index}.txt"
        quoted_urls = " ".join(f'"{url}"' for url in contribution_urls)
        msg_content = MESSAGE_TEMPLATE.format(
            index=index,
            ceremony="phase 1 of the trusted setup",
            command=f"p1c {quoted_urls} {bucket_name}",
        )
        msg_path.write_text(msg_content)
        print(f"Created: {msg_path}")
