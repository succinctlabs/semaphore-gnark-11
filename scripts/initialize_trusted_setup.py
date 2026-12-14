#!/usr/bin/env python3
"""
Initialize a trusted setup ceremony and generate contributor messages.

This script:
1. Initializes phase2 for the circuit from the last phase1 contribution, trusted-setup/phase1
2. Uploads initial phase2 to S3
3. Generates presigned URLs for contributors
4. Creates message files for each contributor

Requires:
- AWS credentials configured (for S3 upload and presigned URL generation)
- The semaphore-gnark-11 binary built
"""

import argparse
import sys
from pathlib import Path

from trusted_setup import (
    REPO_ROOT,
    build_binary,
    generate_messages,
    generate_presigned_urls,
    phase2_init,
    phase2_upload,
    save_beacon_rounds,
)

# Paths
TRUSTED_SETUP_DIR = REPO_ROOT / "trusted-setup"
MESSAGES_DIR = TRUSTED_SETUP_DIR / "messages"

PHASE1_PATH = TRUSTED_SETUP_DIR / "phase1"
PHASE2_PATH = TRUSTED_SETUP_DIR / "phase2"
EVALS_PATH = TRUSTED_SETUP_DIR / "evals"


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Initialize a trusted setup ceremony",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Example:
    python scripts/initialize_trusted_setup.py \\
        --bucket-name my-trusted-setup-bucket \\
        --circuit-path /path/to/circuit.bin \\
        --contribution-count 5 \\
        --phase1-beacon-round 1234567 \\
        --phase2-beacon-round 1234600
        """,
    )
    parser.add_argument(
        "--bucket-name",
        required=True,
        help="S3 bucket name for storing ceremony files",
    )
    parser.add_argument(
        "--circuit-path",
        required=True,
        type=Path,
        help="Path to the circuit R1CS file",
    )
    parser.add_argument(
        "--contribution-count",
        required=True,
        type=int,
        help="Number of expected contributions",
    )
    parser.add_argument(
        "--phase1-beacon-round",
        required=True,
        type=int,
        help="Drand round number for the Phase1 beacon",
    )
    parser.add_argument(
        "--phase2-beacon-round",
        required=True,
        type=int,
        help="Drand round number for the Phase2 beacon (used during finalization)",
    )

    args = parser.parse_args()

    if not PHASE1_PATH.exists():
        print(f"Error: The last phase1 contribution was not found: {PHASE1_PATH}")
        return 1

    if not args.circuit_path.exists():
        print(f"Error: Circuit file not found: {args.circuit_path}")
        return 1

    if args.contribution_count < 1:
        print("Error: Contribution count must be at least 1")
        return 1

    if args.phase1_beacon_round <= 0:
        print("Error: Phase1 beacon round must be a positive drand round number")
        return 1

    if args.phase2_beacon_round <= 0:
        print("Error: Phase2 beacon round must be a positive drand round number")
        return 1

    print("=" * 60)
    print("Trusted Setup Initialization")
    print("=" * 60)
    print(f"Bucket: {args.bucket_name}")
    print(f"Phase1: {PHASE1_PATH}")
    print(f"Circuit: {args.circuit_path}")
    print(f"Contributors: {args.contribution_count}")
    print(f"Phase1 beacon round: {args.phase1_beacon_round}")
    print(f"Phase2 beacon round: {args.phase2_beacon_round}")
    print("=" * 60)

    # Create directories
    TRUSTED_SETUP_DIR.mkdir(parents=True, exist_ok=True)
    MESSAGES_DIR.mkdir(parents=True, exist_ok=True)

    try:
        build_binary()

        phase2_init(
            PHASE1_PATH,
            args.circuit_path,
            PHASE2_PATH,
            EVALS_PATH,
            beacon_round=args.phase1_beacon_round,
        )
        phase2_upload(args.bucket_name)

        save_beacon_rounds(TRUSTED_SETUP_DIR, args.phase1_beacon_round, args.phase2_beacon_round)

        # Generate presigned URLs for each contributor
        # URL index 0 → first contributor uploads phase2-0
        # URL index 1 → second contributor uploads phase2-1, etc.
        urls = generate_presigned_urls(args.bucket_name, args.contribution_count)
        generate_messages(args.bucket_name, urls, MESSAGES_DIR)

        print()
        print("=" * 60)
        print("Initialization complete!")
        print("=" * 60)
        print(f"Messages generated in: {MESSAGES_DIR}")
        print()
        print("Next steps:")
        print("1. Send each contributor their message file (msg1.txt, msg2.txt, ...)")
        print("2. Wait for each contribution to complete in order")
        print(f"3. Verify each contribution with: ./semaphore-gnark-11 p2v <index> {args.bucket_name}")
        print("4. After all contributions, extract keys with: ./semaphore-gnark-11 key ...")
        return 0

    except Exception as e:
        print(f"\nError: {e}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
