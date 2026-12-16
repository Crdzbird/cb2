#!/usr/bin/env bash
# Builds the XCFramework with every slice, packs it, and writes its
# address and checksum into Package.swift at the root of the repository.
#
# A release needs that Package.swift in the tagged commit and this very
# file attached to the GitHub release v<VERSION>: building it again can
# give another checksum.
#
# usage: prepare-release.sh [output] (default bindings/swift/dist)
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
OUT="${1:-$HERE/../dist}"
VERSION="$(cat "$ROOT/VERSION")"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK:?}"' EXIT

CB2_XCFRAMEWORK_WATCHOS=1 bash "$HERE/build-xcframework.sh" "$WORK/Cb2C.xcframework"
cp "$ROOT/LICENSE" "$ROOT/THIRD_PARTY_NOTICES.txt" "$WORK/Cb2C.xcframework/"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)/Cb2C.xcframework.zip"
rm -f "$OUT"
find "$WORK/Cb2C.xcframework" -exec touch -t 202001010000 {} +
(cd "$WORK" && find Cb2C.xcframework -type f | LC_ALL=C sort | TZ=UTC zip -X -q "$OUT" -@)

checksum="$(swift package --package-path "$ROOT" compute-checksum "$OUT")"
address="https://github.com/Crdzbird/cb2/releases/download/v$VERSION/Cb2C.xcframework.zip"
sed -i '' -E -e "s#^let release = .*#let release = \"$address\"#" \
    -e "s#^let checksum = .*#let checksum = \"$checksum\"#" "$ROOT/Package.swift"
echo "$OUT: $(wc -c < "$OUT" | tr -d ' ') bytes, $checksum"
