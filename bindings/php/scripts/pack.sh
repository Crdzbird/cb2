#!/usr/bin/env bash
# Packs the extension as PIE downloads it: its source with the engines, as
# php_cb2-v<version>-src.tgz, to be attached to the GitHub release. PIE takes
# the version in that name from the tag of the release, v and all.
#
# usage: pack.sh [output folder] (default bindings/php/dist)
#
# Run scripts/engine/build_engines.sh computers first.
#
# environment:
#   CB2_ENGINES   the folder scripts/engine/build_engines.sh fills;
#                 default engines of the repository
set -euo pipefail
EXTENSION="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ROOT="$(cd "$EXTENSION/../.." && pwd)"
ENGINES="${CB2_ENGINES:-$ROOT/engines}"
VERSION="$(cat "$ROOT/VERSION")"
OUT="${1:-$EXTENSION/dist}"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK:?}"' EXIT
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)/php_cb2-v$VERSION-src.tgz"

PACKAGE="$WORK/bindings/php"
mkdir -p "$PACKAGE/engines"
cp "$ROOT/composer.json" "$WORK/"
cp -R "$EXTENSION"/{cb2.c,cb2.stub.php,cb2_arginfo.h,config.m4,src} "$PACKAGE/"
cp "$EXTENSION"/{README.md,CHANGELOG.md,LICENSE,THIRD_PARTY_NOTICES.txt} "$PACKAGE/"
cp "$ROOT/bindings/c/include/cb2_c.h" "$PACKAGE/engines/"
for target in macosx-arm64 macosx-x86_64 linux-x86_64 linux-aarch64; do
    mkdir "$PACKAGE/engines/$target"
    cp "$ENGINES/$target/libcb2_c.a" "$PACKAGE/engines/$target/"
done
rm -f "$OUT"
COPYFILE_DISABLE=1 tar --no-xattrs -C "$WORK" -czf "$OUT" composer.json bindings
echo "$OUT: $(wc -c < "$OUT" | tr -d ' ') bytes"
