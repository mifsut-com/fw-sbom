#!/usr/bin/env python3
"""fw-sbom (kept for v1 users): same as `python -m fwsbom`."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from fwsbom.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
