#!/usr/bin/env python3
"""Keeps every file that states the version of cb2 in step with VERSION.

usage: version.py           writes the version of VERSION everywhere
       version.py --check   lists what differs and exits with 1

To release a new version, edit VERSION and run this. Documents that report
a measurement name the version that was measured and are not listed here,
and neither are docs/PROTOCOL.md and docs/SPEC.md, whose version is that of
the format.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FOUND = r"(\d+\.\d+\.\d+)"
FLUTTER = "bindings/flutter/cb2_flutter"

PLACES: list[tuple[str, str]] = [
    ("include/cb2/cb2.hpp", rf'VERSION = "{FOUND}"'),
    ("README.md", rf"Status: version {FOUND}\."),
    ("README.md", rf"\*\*Not reviewed yet\.\*\* Version {FOUND} has"),
    ("bindings/c/README.md", rf"libcb2_c\.{FOUND}\.dylib"),
    ("bindings/c/README.md", rf"libcb2_c\.so\.{FOUND}"),
    ("bindings/c/README.md", rf"cb2_c {FOUND} \(ABI"),
    ("bindings/android/gradle.properties", rf"cb2\.version={FOUND}"),
    ("bindings/android/README.md", rf"io\.github\.crdzbird:cb2-android:{FOUND}"),
    ("bindings/dotnet/src/Cb2/Cb2.csproj", rf"<Version>{FOUND}</Version>"),
    ("bindings/dotnet/README.md", rf"Cb2 is version {FOUND} "),
    ("bindings/java/gradle.properties", rf"(?m)^version={FOUND}"),
    ("bindings/java/README.md", rf"both version {FOUND}:"),
    ("bindings/java/README.md", rf"io\.github\.crdzbird:cb2(?:-kotlin)?:{FOUND}"),
    ("bindings/java/README.md", rf"<version>{FOUND}</version>"),
    ("bindings/java/README.md", rf"cb2 {FOUND} from Java"),
    ("bindings/js/package.json", rf'(?m)^  "version": "{FOUND}"'),
    ("bindings/js/package-lock.json", rf'(?m)\A\{{\n  "name": "cb2",\n  "version": "{FOUND}"'),
    ("bindings/js/package-lock.json", rf'"": \{{\n      "name": "cb2",\n      "version": "{FOUND}"'),
    ("bindings/js/README.md", rf"cb2 is version {FOUND} "),
    ("bindings/go/README.md", rf"cb2/bindings/go@v{FOUND}"),
    ("bindings/go/README.md", rf"`bindings/go/v{FOUND}`"),
    ("bindings/python/src/cb2/__init__.py", rf'__version__ = "{FOUND}"'),
    ("bindings/python/README.md", rf"cb2 is version {FOUND} "),
    ("bindings/python/README.md", rf"cb2 {FOUND} from \.\.\."),
    ("bindings/dart/pubspec.yaml", rf"(?m)^version: {FOUND}"),
    ("bindings/dart/README.md", rf"Status: version {FOUND}\."),
    ("bindings/dart/README.md", rf"cb2 {FOUND}, public true"),
    (f"{FLUTTER}/pubspec.yaml", rf"(?m)^version: {FOUND}"),
    (f"{FLUTTER}/pubspec.yaml", rf"(?m)^  cb2: \^{FOUND}"),
    (f"{FLUTTER}/README.md", rf"Status: version {FOUND}\."),
    ("oauth/js/package.json", rf'(?m)^  "version": "{FOUND}"'),
    ("oauth/js/package.json", rf'"peerDependencies": \{{ "cb2": "\^{FOUND}"'),
    ("oauth/js/README.md", rf"It is version {FOUND}, "),
    ("oauth/python/pyproject.toml", rf'(?m)^version = "{FOUND}"'),
    ("oauth/python/pyproject.toml", rf'"cb2>={FOUND}"'),
    ("oauth/python/README.md", rf"It is version {FOUND}, "),
    ("oauth/java/README.md", rf"It is version {FOUND}, "),
    ("oauth/java/README.md", rf"io\.github\.crdzbird:cb2-oauth:{FOUND}"),
    ("oauth/dotnet/src/Cb2.OAuth/Cb2.OAuth.csproj", rf"<Version>{FOUND}</Version>"),
    ("oauth/dotnet/README.md", rf"It is version {FOUND}, "),
    ("oauth/go/go.mod", rf"cb2/bindings/go v{FOUND}"),
    ("bindings/rust/Cargo.toml", rf'(?m)^version = "{FOUND}"'),
    ("bindings/rust/README.md", rf"cb2 is version {FOUND}, "),
    ("bindings/rust/README.md", rf"from version {FOUND} on"),
    ("bindings/php/config.m4", rf'PHP_CB2_VERSION\], \["{FOUND}"\]'),
    ("bindings/php/README.md", rf"cb2 is version {FOUND}, "),
    ("oauth/rust/Cargo.toml", rf'(?m)^version = "{FOUND}"'),
    ("oauth/rust/Cargo.toml", rf'cb2-token = \{{ version = "{FOUND}"'),
    ("oauth/rust/README.md", rf"It is version {FOUND}, "),
    ("oauth/php/README.md", rf"It is version {FOUND}, "),
    ("Package.swift", rf"releases/download/v{FOUND}/"),
    ("bindings/swift/README.md", rf'from: "{FOUND}"'),
]


def stated(text: str, pattern: str, version: str) -> tuple[str, list[str]]:
    """The text with version in every place pattern finds, and what was there."""
    old: list[str] = []

    def replace(match: re.Match[str]) -> str:
        old.append(match[1])
        start, end = (at - match.start() for at in match.span(1))
        return match[0][:start] + version + match[0][end:]

    return re.sub(pattern, replace, text), old


def header(text: str, version: str) -> tuple[str, list[str]]:
    """The same for the three numbers of cb2_c.h."""
    names = ("MAJOR", "MINOR", "PATCH")
    old = []
    for name, number in zip(names, version.split(".")):
        line = re.search(rf"#define CB2_C_VERSION_{name} (\d+)", text)
        if line is None:
            return text, []
        old.append(line[1])
        text = text.replace(line[0], f"#define CB2_C_VERSION_{name} {number}")
    return text, [".".join(old)]


def main() -> int:
    check = sys.argv[1:] == ["--check"]
    if sys.argv[1:] and not check:
        print(__doc__, file=sys.stderr)
        return 2
    version = (ROOT / "VERSION").read_text().strip()
    if not re.fullmatch(FOUND, version):
        print(f"VERSION holds {version!r}, not a version", file=sys.stderr)
        return 1
    wrong = 0
    for name, pattern in [*PLACES, ("bindings/c/include/cb2_c.h", "")]:
        path = ROOT / name
        before = path.read_text()
        after, old = stated(before, pattern, version) if pattern else header(before, version)
        if not old:
            print(f"{name}: no version where {pattern!r} should find one", file=sys.stderr)
            wrong += 1
        if after != before and check:
            print(f"{name}: {', '.join(sorted(set(old)))} instead of {version}", file=sys.stderr)
            wrong += 1
        if after != before and not check:
            path.write_text(after)
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
