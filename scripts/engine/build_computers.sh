#!/usr/bin/env bash
# Builds the engine of every computer the packages support, or of the ones
# named, into one directory with one folder for each target:
#
#   <output>/macosx-arm64/libcb2_c.dylib     and libcb2_c.a
#   <output>/macosx-x86_64/libcb2_c.dylib    and libcb2_c.a
#   <output>/linux-x86_64/libcb2_c.so        and libcb2_c.a
#   <output>/linux-aarch64/libcb2_c.so       and libcb2_c.a
#   <output>/windows-x86_64/cb2_c.dll        and libcb2_c.a
#
# usage: build_computers.sh [--jni] [target...]
#
# --jni builds the engine of the Java package instead, libcb2_jni.dylib,
# libcb2_jni.so or cb2_jni.dll in the same folders, which needs a JDK.
#
# The packages for .NET, Java, Python, Go and Dart take their engines from
# this directory. One Mac with Docker and MinGW-w64 builds all five; CI
# builds each on a runner that can and brings the folders together.
#
# environment:
#   CB2_ENGINES   the output; default engines of the repository
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
OUT="${CB2_ENGINES:-$ROOT/engines}"
NAME=cb2_c
[[ "${1:-}" != --jni ]] || { NAME=cb2_jni && shift; }
[[ $# -gt 0 ]] || set -- macosx-arm64 macosx-x86_64 linux-x86_64 linux-aarch64 windows-x86_64
for target in "$@"; do
    case "$target" in
        macosx-*) name=lib$NAME.dylib ;;
        linux-*) name=lib$NAME.so ;;
        windows-*) name=$NAME.dll ;;
        *) echo "build_computers.sh: $target is not a computer" >&2 && exit 1 ;;
    esac
    bash "$HERE/build_library.sh" "$target" "$OUT/$target/$name"
    [[ "$NAME" == cb2_jni ]] || bash "$HERE/build_library.sh" "$target" "$OUT/$target/libcb2_c.a"
done
