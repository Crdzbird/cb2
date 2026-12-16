#!/usr/bin/env bash
# Times two builds of libcb2_c against each other with compare.c.
#
# usage: compare.sh <git revision> [new library]
#
# The old library is built with CMake from the revision, as that version
# was built, with the libraries pkg-config finds. The new one is by default
# the engine of this computer, built by scripts/engine/build_library.sh.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
REVISION="$(git -C "$ROOT" rev-parse --short "${1:?usage: compare.sh <git revision> [new library]}")"
NEW="${2:-}"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK:?}"' EXIT

mkdir "$WORK/source"
git -C "$ROOT" archive "$REVISION" | tar -xf - -C "$WORK/source"
cmake -S "$WORK/source" -B "$WORK/old" -G Ninja -DCMAKE_BUILD_TYPE=Release -DCB2_BUILD_BENCH=OFF \
    -DCB2_BUILD_TESTS=OFF -DCB2_BUILD_EXAMPLES=OFF -DCB2_BUILD_PLAYGROUND=OFF > "$WORK/log"
grep -E "Found lib|OpenSSL" "$WORK/log" || true
cmake --build "$WORK/old" --target cb2_c > /dev/null

SUFFIX=so TARGET="linux-$(uname -m)"
if [[ "$(uname -s)" == Darwin ]]; then
    SUFFIX=dylib TARGET="macosx-$(uname -m)"
fi
if [[ -z "$NEW" ]]; then
    NEW="$WORK/libcb2_c.$SUFFIX"
    bash "$ROOT/scripts/engine/build_library.sh" "$TARGET" "$NEW"
fi
cc -O2 -std=gnu11 -Wall -Wextra -I"$ROOT/bindings/c/include" "$ROOT/bindings/c/bench/compare.c" -ldl -o "$WORK/compare"
"$WORK/compare" "$WORK/old/bindings/c/libcb2_c.$SUFFIX" "$NEW"
