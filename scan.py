#!/usr/bin/env python3
"""MIFSUT Scan from a clone: same as `python -m mifsut_scan` or the `mifsut-scan` command."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from mifsut_scan.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
