#!/usr/bin/env python3
"""One-shot Malicious Package Hunter demo — scans the bundled synthetic
sample packages end-to-end, offline. No registry access, nothing executed.

    python demo.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from hunter.cli import Hunter, cmd_sample  # noqa: E402


def main() -> int:
    print("=" * 64)
    print(" Malicious Package Hunter — prototype (static pipeline, offline)")
    print("=" * 64 + "\n")
    return cmd_sample(Hunter())


if __name__ == "__main__":
    raise SystemExit(main())
