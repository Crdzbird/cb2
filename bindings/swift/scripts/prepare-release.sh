#!/usr/bin/env bash
# Builds the XCFramework with every slice, packs it, and writes its
# address and checksum into Package.swift at the root of the repository.
#
# A release needs that Package.swift in the tagged commit and this very
# file attached to the GitHub release v<VERSION>. Building it again with the
# same Xcode gives the same file; another Xcode can give another checksum.
#
# usage: prepare-release.sh [output] (default bindings/swift/dist)
#        prepare-release.sh --check
#
# --check builds nothing: it stops when the archive in bindings/swift/dist
# is not the one Package.swift names.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
VERSION="$(cat "$ROOT/VERSION")"

if [[ "${1:-}" == --check ]]; then
    archive="$ROOT/bindings/swift/dist/Cb2C.xcframework.zip"
    [[ -f "$archive" ]] || { echo "no $archive; run prepare-release.sh" >&2 && exit 1; }
    if ! grep -q "^let checksum = \"$(shasum -a 256 "$archive" | cut -d' ' -f1)\"$" "$ROOT/Package.swift"; then
        echo "$archive is not the archive Package.swift names; run prepare-release.sh and commit Package.swift" >&2
        exit 1
    fi
    exit 0
fi

OUT="${1:-$HERE/../dist}"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK:?}"' EXIT

CB2_XCFRAMEWORK_WATCHOS=1 bash "$HERE/build-xcframework.sh" "$WORK/Cb2C.xcframework"
cp "$ROOT/LICENSE" "$ROOT/THIRD_PARTY_NOTICES.txt" "$WORK/Cb2C.xcframework/"
# Xcode lists the libraries in another order each time.
python3 - "$WORK/Cb2C.xcframework/Info.plist" << 'EOF'
import plistlib
import sys

with open(sys.argv[1], "rb") as file:
    info = plistlib.load(file)
info["AvailableLibraries"].sort(key=lambda library: library["LibraryIdentifier"])
with open(sys.argv[1], "wb") as file:
    plistlib.dump(info, file)
EOF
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
