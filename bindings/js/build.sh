#!/usr/bin/env bash
# Build the JavaScript core: bindings/js/dist/cb2_core.js and cb2_core.wasm
# from the C ABI in bindings/c/src/cb2_c.cpp, compiled with Emscripten for
# size. The wasm32 dependencies come from scripts/engine/build_deps.sh, or
# from the prefix CB2_WASM_PREFIX names. OpenSSL is not used, so XChaCha20
# is libsodium's. The dist files are committed, like web/dist, and the
# wasm is checked against scripts/engine/size_limits.txt.
#
# The memory starts small and grows on demand. The deepest call, making an
# ML-DSA-65 signature, needs less than 96 KB of the 256 KB stack; below
# the stack there is nothing, so running out of it stops the call.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
PREFIX="${CB2_WASM_PREFIX:-$(bash "$ROOT/scripts/engine/build_deps.sh" wasm32)}"
# shellcheck source=../../scripts/engine/targets.sh
source "$ROOT/scripts/engine/targets.sh"
EXPORTS="$(cb2_functions "$ROOT" | sed 's/^/_/' | paste -sd, -),_malloc,_free"
RUNTIME="ccall,cwrap,addFunction,removeFunction,UTF8ToString,stringToUTF8,lengthBytesUTF8,HEAPU8,getValue,setValue"
mkdir -p "$HERE/dist"
RANDOM_SOURCE="$(mktemp -d)"
trap 'rm -rf "${RANDOM_SOURCE:?}"' EXIT
emcc -Oz -DNDEBUG -Wall -Wextra -Wpedantic -c "$ROOT/bindings/c/src/web_random.c" -o "$RANDOM_SOURCE/web_random.o"
em++ -std=c++20 -Oz -DNDEBUG -fwasm-exceptions \
    -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow \
    -DCB2_HAS_PQ=1 -I "$ROOT/include" -I "$ROOT/bindings/c/include" -I "$PREFIX/include" \
    "$ROOT/bindings/c/src/cb2_c.cpp" "$RANDOM_SOURCE/web_random.o" -L"$PREFIX/lib" -lsodium -lblake3 -loqs \
    -sMODULARIZE=1 -sEXPORT_ES6=1 -sEXPORT_NAME=createCb2Core \
    -sEXPORTED_FUNCTIONS="$EXPORTS" \
    -sEXPORTED_RUNTIME_METHODS="$RUNTIME" \
    -sALLOW_TABLE_GROWTH=1 \
    -sALLOW_MEMORY_GROWTH=1 -sSTACK_SIZE=256KB -sINITIAL_HEAP=1MB -Wl,--stack-first -sENVIRONMENT=web,node \
    -sFILESYSTEM=0 -sASSERTIONS=0 -sTEXTDECODER=2 \
    -o "$HERE/dist/cb2_core.js"
bash "$ROOT/scripts/engine/check_size.sh" wasm32 "$HERE/dist/cb2_core.wasm"
