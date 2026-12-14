#!/usr/bin/env python3
"""Upload the imported phase 1 to S3 and generate a message with presigned URLs for each contributor."""

import argparse
import sys

from trusted_setup import (
    REPO_ROOT,
    build_binary,
    generate_phase1_messages,
    generate_phase1_urls,
    phase1_upload,
)

TRUSTED_SETUP_DIR = REPO_ROOT / "trusted-setup"
MESSAGES_DIR = TRUSTED_SETUP_DIR / "messages"

PHASE1_PATH = TRUSTED_SETUP_DIR / "phase1-0"


def main() -> int:
    parser = argparse.ArgumentParser(description="Start phase 1 of a trusted setup ceremony")
    parser.add_argument(
        "--bucket-name",
        required=True,
        help="S3 bucket name for storing ceremony files",
    )
    parser.add_argument(
        "--contribution-count",
        required=True,
        type=int,
        help="Number of expected contributions",
    )

    args = parser.parse_args()

    if not PHASE1_PATH.exists():
        print(f"Error: The imported phase1 was not found: {PHASE1_PATH}")
        return 1

    if args.contribution_count < 1:
        print("Error: Contribution count must be at least 1")
        return 1

    try:
        build_binary()

        phase1_upload(args.bucket_name)

        urls = generate_phase1_urls(args.bucket_name, args.contribution_count)
        generate_phase1_messages(args.bucket_name, urls, MESSAGES_DIR)

        print()
        print(f"Messages generated in: {MESSAGES_DIR}")
        print()
        print("Next steps:")
        print("1. Send each contributor their message file (phase1-msg1.txt, phase1-msg2.txt, ...)")
        print("2. Wait for each contribution to complete in order")
        print(f"3. Verify each contribution with: ./semaphore-gnark-11 p1v <index> {args.bucket_name}")
        return 0

    except Exception as e:
        print(f"\nError: {e}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
