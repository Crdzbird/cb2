#!/usr/bin/env python3
"""Copies LICENSE and THIRD_PARTY_NOTICES.txt into every package.

usage: notices.py           writes the copies
       notices.py --check   lists the copies that differ and exits with 1

A package is built from its own directory, so each one holds its copies.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FILES = ("LICENSE", "THIRD_PARTY_NOTICES.txt")
PACKAGES = (
    "bindings/dart",
    "bindings/dotnet",
    "bindings/flutter/cb2_flutter",
    "bindings/go",
    "bindings/js",
    "bindings/php",
    "bindings/python",
    "bindings/rust",
)


def main() -> int:
    check = sys.argv[1:] == ["--check"]
    if sys.argv[1:] and not check:
        print(__doc__, file=sys.stderr)
        return 2
    stale = []
    for package in PACKAGES:
        for name in FILES:
            text = (ROOT / name).read_bytes()
            copy = ROOT / package / name
            if copy.is_file() and copy.read_bytes() == text:
                continue
            stale.append(str(copy.relative_to(ROOT)))
            if not check:
                copy.parent.mkdir(parents=True, exist_ok=True)
                copy.write_bytes(text)
    for path in stale:
        print(f"{path} {'differs from the one at the root' if check else 'written'}")
    return 1 if check and stale else 0


if __name__ == "__main__":
    sys.exit(main())
