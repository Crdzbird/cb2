#!/usr/bin/env bash
# Builds the C ABI of cb2 (bindings/c) for one target as one library with
# libsodium, BLAKE3 and liboqs inside. The functions of cb2_c.h are all it
# exports, so it cannot clash with another copy of those three.
#
# usage: build_library.sh <target> <output> [install name]
#
# The target is one of build_deps.sh, which builds the dependencies; it
# covers the Apple targets, native on Linux and windows-x86_64. Android
# goes through bindings/flutter/cb2_flutter/src/CMakeLists.txt and wasm32
# through bindings/js/build.sh. Code for phones and watches is compiled
# for size, code for computers for speed.
#
# The output is a shared library that needs nothing but the system, checked
# against size_limits.txt. For an Apple target an output that ends in .a is
# a static library instead: one object linked ahead of time, from which the
# linker of an app takes only what the app calls. It needs libc++.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
TARGET="${1:?usage: build_library.sh <target> <output> [install name]}"
OUT="${2:?usage: build_library.sh <target> <output> [install name]}"
INSTALL_NAME="${3:-@rpath/$(basename "$OUT")}"
VERSION="$(cat "$ROOT/VERSION")"
# shellcheck source=targets.sh
source "$HERE/targets.sh"

die() {
    echo "build_library.sh: $1" >&2
    exit 1
}

PREFIX="$(bash "$HERE/build_deps.sh" "$TARGET")"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK:?}"' EXIT
mkdir -p "$(dirname "$OUT")"
cb2_functions "$ROOT" > "$WORK/functions"
LIBS=("$PREFIX/lib/libsodium.a" "$PREFIX/lib/libblake3.a" "$PREFIX/lib/liboqs.a")
FLAGS=(-DNDEBUG -DCB2_HAS_PQ=1 -DCB2_C_BUILDING -ffunction-sections -fdata-sections -fvisibility=hidden
    -I"$ROOT/include" -I"$ROOT/bindings/c/include" -I"$PREFIX/include")
CXXFLAGS=(-std=c++20 -fvisibility-inlines-hidden
    -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow)

objects() {
    "${CC[@]}" "${FLAGS[@]}" -c "$ROOT/bindings/c/src/unused_code.c" -o "$WORK/unused_code.o"
    "${CXX[@]}" "${CXXFLAGS[@]}" "${FLAGS[@]}" -c "$ROOT/bindings/c/src/cb2_c.cpp" -o "$WORK/cb2_c.o"
}

library_apple() {
    local triple sysroot
    triple="$(apple_triple "$TARGET")"
    sysroot="$(xcrun --sdk "${TARGET%%-*}" --show-sdk-path)"
    [[ "$TARGET" == macosx-* ]] && FLAGS+=(-O2) || FLAGS+=(-Os)
    FLAGS+=(-target "$triple" -isysroot "$sysroot")
    CC=(xcrun clang)
    CXX=(xcrun clang++)
    objects
    sed 's/^/_/' "$WORK/functions" > "$WORK/exports"
    if [[ "$OUT" == *.a ]]; then
        "${CXX[@]}" -target "$triple" -isysroot "$sysroot" -nostdlib -r -Wl,-x \
            -Wl,-exported_symbols_list,"$WORK/exports" \
            -o "$WORK/engine.o" "$WORK/cb2_c.o" "$WORK/unused_code.o" "${LIBS[@]}"
        xcrun libtool -static -o "$OUT" "$WORK/engine.o"
        xcrun nm -gU "$WORK/engine.o" | awk '{ sub(/^_/, "", $3); print $3 }' | sort -u > "$WORK/exported"
        return
    fi
    "${CXX[@]}" -target "$triple" -isysroot "$sysroot" -dynamiclib -install_name "$INSTALL_NAME" \
        -compatibility_version "${VERSION%.*}.0" -current_version "$VERSION" \
        -Wl,-dead_strip -Wl,-exported_symbols_list,"$WORK/exports" \
        -o "$OUT" "$WORK/cb2_c.o" "$WORK/unused_code.o" "${LIBS[@]}"
    xcrun strip -x "$OUT"
    xcrun nm -gU "$OUT" | awk '{ sub(/^_/, "", $3); print $3 }' | sort -u > "$WORK/exported"
}

library_linux() {
    CC=("${CC:-cc}")
    CXX=("${CXX:-c++}")
    FLAGS+=(-O2 -fPIC)
    objects
    { echo "{ global:"; sed 's/$/;/' "$WORK/functions"; echo "local: *; };"; } > "$WORK/map"
    "${CXX[@]}" -shared -static-libstdc++ -static-libgcc -Wl,-soname,"$(basename "$OUT")" \
        -Wl,--gc-sections -Wl,--exclude-libs,ALL -Wl,--no-undefined -Wl,--version-script="$WORK/map" -s \
        -o "$OUT" "$WORK/cb2_c.o" "$WORK/unused_code.o" "${LIBS[@]}" -lm
    nm -D --defined-only "$OUT" | awk '{ print $3 }' | sort -u > "$WORK/exported"
}

library_windows() {
    local tool=x86_64-w64-mingw32
    CC=("$tool-gcc")
    CXX=("$tool-g++")
    FLAGS+=(-O2 -DSODIUM_STATIC=1)
    objects
    "${CXX[@]}" -shared -static -Wl,--gc-sections -s -o "$OUT" \
        "$WORK/cb2_c.o" "$WORK/unused_code.o" "${LIBS[@]}" -ladvapi32
    "$tool-objdump" -p "$OUT" | sed -nE 's/^.*\].*[^a-z0-9_](cb2_[a-z0-9_]+)$/\1/p' | sort -u > "$WORK/exported"
}

case "$TARGET-$(uname -s)" in
    macosx-* | iphoneos-* | iphonesimulator-* | watchos-* | watchsimulator-*) library_apple ;;
    native-Linux) library_linux ;;
    windows-x86_64-*) library_windows ;;
    *) die "no shared library for $TARGET on $(uname -s)" ;;
esac
if ! diff "$WORK/exported" "$WORK/functions" >&2; then
    die "$OUT exports other symbols than the functions of cb2_c.h"
fi
[[ "$OUT" != *.a ]] || exit 0
NAME="$TARGET"
[[ "$TARGET" != native ]] || NAME="linux-$(uname -m)"
bash "$HERE/check_size.sh" "$NAME" "$OUT"
