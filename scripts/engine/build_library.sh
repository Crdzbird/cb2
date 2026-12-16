#!/usr/bin/env bash
# Builds the C ABI of cb2 (bindings/c) for one target as one library with
# libsodium, BLAKE3 and liboqs inside. The functions of cb2_c.h are all it
# exports, so it cannot clash with another copy of those three.
#
# usage: build_library.sh <target> <output> [install name]
#
# The target is one of build_deps.sh, which builds the dependencies; it
# covers the Apple targets, linux-x86_64, linux-aarch64, native on Linux
# and windows-x86_64. Android goes through
# bindings/flutter/cb2_flutter/src/CMakeLists.txt and wasm32 through
# bindings/js/build.sh. Code for phones and watches is compiled for size,
# code for computers for speed. The two Linux targets are built with
# Docker in the container of pins.sh, on any system that runs it.
#
# The output is a shared library that needs nothing but the system, checked
# against size_limits.txt. An output that ends in .a is a static library
# instead: one object linked ahead of time, from which the linker of a
# program takes only what the program calls. On Apple systems it needs
# libc++, which is part of them; elsewhere the C++ runtime is inside, so
# that a C compiler is enough to link it: with -lm -pthread on Linux, and
# with -ladvapi32 -l:libwinpthread.a and MinGW-w64 on Windows.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
TARGET="${1:?usage: build_library.sh <target> <output> [install name]}"
OUT="${2:?usage: build_library.sh <target> <output> [install name]}"
INSTALL_NAME="${3:-@rpath/$(basename "$OUT")}"
VERSION="$(cat "$ROOT/VERSION")"
# shellcheck source=pins.sh
source "$HERE/pins.sh"
# shellcheck source=targets.sh
source "$HERE/targets.sh"

die() {
    echo "build_library.sh: $1" >&2
    exit 1
}

mkdir -p "$(dirname "$OUT")"
OUT="$(cd "$(dirname "$OUT")" && pwd)/$(basename "$OUT")"

# Runs this script again inside the container for a Linux target. The
# repository is all the container sees, so the output takes a step through
# its cache.
in_container() {
    local image="$MANYLINUX_X86_64" platform=linux/amd64 step=".engine-cache/out/$TARGET"
    [[ "$TARGET" != linux-aarch64 ]] || image="$MANYLINUX_AARCH64" platform=linux/arm64
    command -v docker > /dev/null || die "$TARGET is built with Docker, which is not here"
    mkdir -p "$ROOT/$step"
    docker run --rm --platform "$platform" --user "$(id -u):$(id -g)" \
        -e HOME=/tmp -e CB2_ENGINE_IN_CONTAINER=1 -v "$ROOT:/cb2" "$image" \
        bash /cb2/scripts/engine/build_library.sh "$TARGET" "/cb2/$step/$(basename "$OUT")"
    mv "$ROOT/$step/$(basename "$OUT")" "$OUT"
}

if [[ "$TARGET" == linux-* && -z "${CB2_ENGINE_IN_CONTAINER:-}" ]]; then
    in_container
    exit
fi

PREFIX="$(bash "$HERE/build_deps.sh" "$TARGET")"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK:?}"' EXIT
cb2_functions "$ROOT" > "$WORK/functions"
LIBS=("$PREFIX/lib/libsodium.a" "$PREFIX/lib/libblake3.a" "$PREFIX/lib/liboqs.a")
FLAGS=(-DNDEBUG -DCB2_HAS_PQ=1 -ffunction-sections -fdata-sections -fvisibility=hidden
    -I"$ROOT/include" -I"$ROOT/bindings/c/include" -I"$PREFIX/include")
[[ "$OUT" == *.a ]] && FLAGS+=(-DCB2_C_STATIC) || FLAGS+=(-DCB2_C_BUILDING)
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
        xcrun nm -gU "$WORK/engine.o" | awk '{ sub(/^_/, "", $3); print $3 }' | LC_ALL=C sort -u > "$WORK/exported"
        return
    fi
    "${CXX[@]}" -target "$triple" -isysroot "$sysroot" -dynamiclib -install_name "$INSTALL_NAME" \
        -compatibility_version "${VERSION%.*}.0" -current_version "$VERSION" \
        -Wl,-dead_strip -Wl,-exported_symbols_list,"$WORK/exports" \
        -o "$OUT" "$WORK/cb2_c.o" "$WORK/unused_code.o" "${LIBS[@]}"
    xcrun strip -x "$OUT"
    xcrun nm -gU "$OUT" | awk '{ sub(/^_/, "", $3); print $3 }' | LC_ALL=C sort -u > "$WORK/exported"
}

# One object from the engine and the C++ runtime.
#
# usage: one_object <linker option>...
one_object() {
    local roots=()
    while read -r name; do roots+=("-Wl,-u,$name"); done < "$WORK/functions"
    "${CXX[@]}" -r -nostdlib "${roots[@]}" -o "$WORK/all.o" \
        "$WORK/cb2_c.o" "$WORK/unused_code.o" "${LIBS[@]}" \
        "$("${CXX[@]}" -print-file-name=libstdc++.a)" "$("${CXX[@]}" -print-file-name=libgcc_eh.a)" "$@"
}

# Only the functions of cb2_c.h stay visible in the object. The groups the
# compiler makes for inline functions are dissolved, since a linker could
# otherwise drop one of ours for another of the same name, whose symbols we
# no longer see. objcopy does not make the unique symbols of GNU C++ local,
# so it makes them weak first.
static_linux() {
    one_object -Wl,--gc-sections -Wl,--force-group-allocation
    objcopy --wildcard --weaken-symbol='_Z*' "$WORK/all.o"
    objcopy --strip-unneeded --keep-global-symbols="$WORK/functions" "$WORK/all.o" "$WORK/engine.o"
    rm -f "$OUT"
    ar rcsD "$OUT" "$WORK/engine.o"
    nm -g --defined-only "$OUT" | awk 'NF == 3 { print $3 }' | LC_ALL=C sort -u > "$WORK/exported"
}

# The groups cannot be dissolved in an object for Windows, so there every
# name but those of cb2_c.h gets a prefix of ours instead.
static_windows() {
    one_object
    defined "$WORK/all.o" | comm -23 - "$WORK/functions" | awk '{ print $1, "cb2__" $1 }' > "$WORK/names"
    "$tool-objcopy" --strip-debug --redefine-syms="$WORK/names" "$WORK/all.o" "$WORK/engine.o"
    rm -f "$OUT"
    "$tool-ar" rcsD "$OUT" "$WORK/engine.o"
    defined "$OUT" | grep -v '^cb2__' > "$WORK/exported"
}

defined() {
    "$tool-nm" -g --defined-only "$1" | awk 'NF == 3 { print $3 }' | LC_ALL=C sort -u
}

library_linux() {
    local options=()
    CC=("${CC:-cc}")
    CXX=("${CXX:-c++}")
    FLAGS+=(-O2 -fPIC)
    objects
    if [[ "$OUT" == *.a ]]; then
        static_linux
        return
    fi
    # The pages of arm64 can be 64 KB, and the padding that gives code pages
    # of its own would be a quarter of the file.
    [[ "$(uname -m)" != aarch64 ]] || options=(-Wl,-z,noseparate-code)
    { echo "{ global:"; sed 's/$/;/' "$WORK/functions"; echo "local: *; };"; } > "$WORK/map"
    "${CXX[@]}" -shared ${options[@]+"${options[@]}"} -static-libstdc++ -static-libgcc -Wl,-soname,"$(basename "$OUT")" \
        -Wl,--gc-sections -Wl,--exclude-libs,ALL -Wl,--no-undefined -Wl,--version-script="$WORK/map" -s \
        -o "$OUT" "$WORK/cb2_c.o" "$WORK/unused_code.o" "${LIBS[@]}" -lm -pthread
    nm -D --defined-only "$OUT" | awk '{ print $3 }' | LC_ALL=C sort -u > "$WORK/exported"
}

library_windows() {
    local tool=x86_64-w64-mingw32
    CC=("$tool-gcc")
    CXX=("$tool-g++")
    FLAGS+=(-O2 -DSODIUM_STATIC=1)
    objects
    if [[ "$OUT" == *.a ]]; then
        static_windows
        return
    fi
    "${CXX[@]}" -shared -static -Wl,--gc-sections -s -o "$OUT" \
        "$WORK/cb2_c.o" "$WORK/unused_code.o" "${LIBS[@]}" -ladvapi32
    "$tool-objdump" -p "$OUT" | sed -nE 's/^.*\].*[^a-z0-9_](cb2_[a-z0-9_]+)$/\1/p' | LC_ALL=C sort -u > "$WORK/exported"
}

case "$TARGET-$(uname -s)" in
    macosx-* | iphoneos-* | iphonesimulator-* | watchos-* | watchsimulator-*) library_apple ;;
    native-Linux | linux-*-Linux) library_linux ;;
    windows-x86_64-*) library_windows ;;
    *) die "no library for $TARGET on $(uname -s)" ;;
esac
if ! diff "$WORK/exported" "$WORK/functions" >&2; then
    die "$OUT exports other symbols than the functions of cb2_c.h"
fi
[[ "$OUT" != *.a ]] || exit 0
NAME="$TARGET"
[[ "$TARGET" != native ]] || NAME="linux-$(uname -m)"
bash "$HERE/check_size.sh" "$NAME" "$OUT"
