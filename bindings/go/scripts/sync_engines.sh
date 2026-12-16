#!/usr/bin/env bash
# Copies cb2_c.h and the static library of every platform into the module,
# which must hold them, since go get takes a module as it is in git.
#
# usage: bash bindings/go/scripts/sync_engines.sh [--check | target...]
#
# With targets it copies only those, to test a change on one platform; that
# is not for a commit.
# --check copies nothing: it stops when the header differs from the one of
# bindings/c or when the engines in the module were built from other
# sources than the ones here. A release needs it to pass; between releases
# the engines may be older, so that git does not get 5 MB with every
# change.
#
# environment:
#   CB2_ENGINES   the folder scripts/engine/build_engines.sh fills;
#                 default engines of the repository
set -euo pipefail
MODULE="$(cd "$(dirname "$0")/.." && pwd)"
ROOT="$(cd "$MODULE/../.." && pwd)"
ENGINES="${CB2_ENGINES:-$ROOT/engines}"
RECORD="$MODULE/internal/engine/SOURCES"

sha256() {
    if command -v sha256sum > /dev/null; then sha256sum "$@"; else shasum -a 256 "$@"; fi
}

sources() {
    cd "$ROOT"
    find include/cb2 bindings/c/include bindings/c/src scripts/engine/pins.sh scripts/engine/build_deps.sh \
        -type f ! -name web_random.c | LC_ALL=C sort | while read -r file; do sha256 "$file"; done | sha256 | cut -d' ' -f1
}

if [[ "${1:-}" == --check ]]; then
    cmp "$ROOT/bindings/c/include/cb2_c.h" "$MODULE/cb2_c.h"
    if [[ "$(cat "$RECORD")" != "$(sources)" ]]; then
        echo "the engines of the Go module are older than the sources; build them and run sync_engines.sh" >&2
        exit 1
    fi
    exit 0
fi

cp "$ROOT/bindings/c/include/cb2_c.h" "$MODULE/cb2_c.h"
while read -r target folder; do
    [[ $# -eq 0 || " $* " == *" $target "* ]] || continue
    cp "$ENGINES/$target/libcb2_c.a" "$MODULE/internal/engine/$folder/libcb2_c.a"
done << 'TARGETS'
macosx-arm64 darwin_arm64
macosx-x86_64 darwin_amd64
linux-x86_64 linux_amd64
linux-aarch64 linux_arm64
windows-x86_64 windows_amd64
TARGETS
[[ $# -gt 0 ]] || sources > "$RECORD"
