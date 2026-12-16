#!/usr/bin/env bash
# Builds the release archive of the C library for one computer:
#
#   cb2_c-<version>-<target>/
#     include/cb2_c.h
#     lib/            the shared and the static library, cb2_c.pc for
#                     pkg-config and the CMake package cb2_c
#     bin/cb2_c.dll   on Windows
#     LICENSE, THIRD_PARTY_NOTICES.txt
#
# Both libraries have libsodium, BLAKE3 and liboqs inside, so neither the
# archive nor a program linked with it needs any of them. The archive can
# be unpacked anywhere and moved: nothing in it names an absolute path.
#
# usage: package.sh <target> <output directory>
#
# The targets are those of scripts/engine/build_computers.sh.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
TARGET="${1:?usage: package.sh <target> <output directory>}"
mkdir -p "${2:?usage: package.sh <target> <output directory>}"
OUT="$(cd "$2" && pwd)"
VERSION="$(cat "$ROOT/VERSION")"
ABI="$(awk '$1 == "#define" && $2 == "CB2_C_ABI_VERSION" { print $3 }' "$ROOT/bindings/c/include/cb2_c.h")"
NAME="cb2_c-$VERSION-$TARGET"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK:?}"' EXIT
STAGE="$WORK/$NAME"
mkdir -p "$STAGE/include" "$STAGE/lib/pkgconfig" "$STAGE/lib/cmake/cb2_c"
cp "$ROOT/bindings/c/include/cb2_c.h" "$STAGE/include/"
cp "$ROOT/LICENSE" "$ROOT/THIRD_PARTY_NOTICES.txt" "$STAGE/"

build() {
    bash "$ROOT/scripts/engine/build_library.sh" "$TARGET" "$1"
}

IMPLIB=""
case "$TARGET" in
    macosx-*)
        build "$STAGE/lib/libcb2_c.$ABI.dylib"
        ln -s "libcb2_c.$ABI.dylib" "$STAGE/lib/libcb2_c.dylib"
        SHARED="lib/libcb2_c.$ABI.dylib" RUNTIME="-lc++"
        ;;
    linux-*)
        build "$STAGE/lib/libcb2_c.so.$ABI"
        ln -s "libcb2_c.so.$ABI" "$STAGE/lib/libcb2_c.so"
        SHARED="lib/libcb2_c.so.$ABI" RUNTIME="-lm -pthread"
        ;;
    windows-x86_64)
        build "$STAGE/bin/cb2_c.dll"
        source "$ROOT/scripts/engine/targets.sh"
        { echo "LIBRARY cb2_c.dll"; echo "EXPORTS"; cb2_functions "$ROOT"; } > "$WORK/cb2_c.def"
        x86_64-w64-mingw32-dlltool -m i386:x86-64 -d "$WORK/cb2_c.def" -l "$STAGE/lib/cb2_c.lib"
        SHARED="bin/cb2_c.dll" RUNTIME="-ladvapi32 -l:libwinpthread.a" IMPLIB='IMPORTED_IMPLIB "${_cb2_c}/lib/cb2_c.lib"'
        ;;
    *)
        echo "package.sh: $TARGET is not a computer" >&2
        exit 1
        ;;
esac
build "$STAGE/lib/libcb2_c.a"

cat > "$STAGE/lib/pkgconfig/cb2_c.pc" << PC
prefix=\${pcfiledir}/../..
libdir=\${prefix}/lib
includedir=\${prefix}/include

Name: cb2_c
Description: The C ABI of cb2 tokens: cb2.local, cb2.public, kcb2.seal and holder proofs
URL: https://github.com/Crdzbird/cb2
Version: $VERSION
Libs: -L\${libdir} -lcb2_c
Libs.private: $RUNTIME
Cflags: -I\${includedir}
PC

cat > "$STAGE/lib/cmake/cb2_c/cb2_cConfig.cmake" << CMAKE
get_filename_component(_cb2_c "\${CMAKE_CURRENT_LIST_DIR}/../../.." ABSOLUTE)
set(cb2_c_HAS_PUBLIC ON)
if(NOT TARGET cb2_c::cb2_c)
    add_library(cb2_c::cb2_c SHARED IMPORTED)
    set_target_properties(cb2_c::cb2_c PROPERTIES
        IMPORTED_LOCATION "\${_cb2_c}/$SHARED"
        $IMPLIB
        INTERFACE_INCLUDE_DIRECTORIES "\${_cb2_c}/include")
    add_library(cb2_c::cb2_c_static STATIC IMPORTED)
    set_target_properties(cb2_c::cb2_c_static PROPERTIES
        IMPORTED_LOCATION "\${_cb2_c}/lib/libcb2_c.a"
        INTERFACE_COMPILE_DEFINITIONS CB2_C_STATIC
        INTERFACE_LINK_LIBRARIES "${RUNTIME// /;}"
        INTERFACE_INCLUDE_DIRECTORIES "\${_cb2_c}/include")
endif()
unset(_cb2_c)
CMAKE

cat > "$STAGE/lib/cmake/cb2_c/cb2_cConfigVersion.cmake" << CMAKE
set(PACKAGE_VERSION "$VERSION")
if(PACKAGE_FIND_VERSION VERSION_GREATER PACKAGE_VERSION
        OR NOT PACKAGE_FIND_VERSION_MAJOR STREQUAL "${VERSION%%.*}")
    set(PACKAGE_VERSION_COMPATIBLE FALSE)
else()
    set(PACKAGE_VERSION_COMPATIBLE TRUE)
    if(PACKAGE_FIND_VERSION VERSION_EQUAL PACKAGE_VERSION)
        set(PACKAGE_VERSION_EXACT TRUE)
    endif()
endif()
CMAKE

if [[ "$TARGET" == windows-* ]]; then
    rm -f "$OUT/$NAME.zip"
    (cd "$WORK" && zip -qr "$OUT/$NAME.zip" "$NAME")
    echo "$OUT/$NAME.zip"
else
    COPYFILE_DISABLE=1 tar -C "$WORK" -czf "$OUT/$NAME.tar.gz" "$NAME"
    echo "$OUT/$NAME.tar.gz"
fi
