#!/usr/bin/env python3
"""Compatibility entry point for the legacy CI check name.

Delegates to scripts/v1/privacy-scan.py. With no arguments it keeps the old
behaviour of scanning tracked files from the working tree; any arguments are
forwarded unchanged (for example --diff BASE..HEAD or --json).
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

SCANNER = Path(__file__).resolve().parents[1] / 'v1' / 'privacy-scan.py'


def main() -> int:
    args = sys.argv[1:] or ['--tracked']
    return subprocess.call([sys.executable, str(SCANNER), *args])


if __name__ == '__main__':
    sys.exit(main())
