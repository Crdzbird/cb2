#!/usr/bin/env bash
# Builds a program outside the repository on the root package and the
# archive a release would have, and runs it: the quick start of README.md.
# The archive must be the one Package.swift names. It is unpacked here,
# since SwiftPM only downloads it once the release exists.
#
# usage: check-package.sh [archive] (default bindings/swift/dist/Cb2C.xcframework.zip)
set -euo pipefail
PACKAGE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ROOT="$(cd "$PACKAGE/../.." && pwd)"
ARCHIVE="${1:-$PACKAGE/dist/Cb2C.xcframework.zip}"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK:?}"' EXIT

checksum="$(swift package --package-path "$ROOT" compute-checksum "$ARCHIVE")"
if ! grep -q "let checksum = \"$checksum\"" "$ROOT/Package.swift"; then
    echo "Package.swift names another archive than $ARCHIVE ($checksum)" >&2
    exit 1
fi
mkdir -p "$WORK/cb2/bindings/swift/Sources" "$WORK/app/Sources/app"
cp "$ROOT/Package.swift" "$WORK/cb2/"
cp -R "$PACKAGE/Sources/Cb2" "$WORK/cb2/bindings/swift/Sources/"
unzip -q "$ARCHIVE" -d "$WORK/cb2/bindings/swift"
awk '/^## Quick start/ { found = 1 } found && /^```swift$/ { on = 1; next } on && /^```$/ { exit } on' \
    "$PACKAGE/README.md" > "$WORK/app/Sources/app/main.swift"
cat > "$WORK/app/Package.swift" << 'EOF'
// swift-tools-version: 6.0

import PackageDescription

let package = Package(
    name: "app",
    platforms: [.macOS(.v13)],
    dependencies: [.package(path: "../cb2")],
    targets: [.executableTarget(name: "app", dependencies: [.product(name: "Cb2", package: "cb2")])]
)
EOF
swift run --package-path "$WORK/app" -c release app 2> "$WORK/log" | tee "$WORK/out" || { cat "$WORK/log" >&2; exit 1; }
grep -q '^refused: the token is for another audience' "$WORK/out"
