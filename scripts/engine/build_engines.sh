#!/usr/bin/env bash
# Builds the engines the packages ship into one directory with one folder
# for each target:
#
#   computers   macosx-arm64, macosx-x86_64      libcb2_c.dylib, libcb2_c.a
#               linux-x86_64, linux-aarch64      libcb2_c.so, libcb2_c.a
#               windows-x86_64                   cb2_c.dll, libcb2_c.a
#   phones      iphoneos-arm64, iphonesimulator-arm64,
#               iphonesimulator-x86_64           libcb2_c.dylib
#               android-arm64-v8a, android-armeabi-v7a,
#               android-x86_64                   libcb2_c.so
#
# usage: build_engines.sh [--jni] [computers | phones | target]...
#
# Without a name it builds the computers. --jni builds the engine of the
# Java package instead, libcb2_jni.dylib, libcb2_jni.so or cb2_jni.dll in
# the same folders, which needs a JDK.
#
# The packages for .NET, Java, Python, Go and Dart take their engines from
# this directory. One Mac with Docker, MinGW-w64 and an Android NDK builds
# all of them; CI builds each on a runner that can and brings the folders
# together.
#
# environment:
#   CB2_ENGINES   the output; default engines of the repository
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
OUT="${CB2_ENGINES:-$ROOT/engines}"
NAME=cb2_c
[[ "${1:-}" != --jni ]] || { NAME=cb2_jni && shift; }
[[ $# -gt 0 ]] || set -- computers

TARGETS=()
for name in "$@"; do
    case "$name" in
        computers) TARGETS+=(macosx-arm64 macosx-x86_64 linux-x86_64 linux-aarch64 windows-x86_64) ;;
        phones) TARGETS+=(iphoneos-arm64 iphonesimulator-arm64 iphonesimulator-x86_64
            android-arm64-v8a android-armeabi-v7a android-x86_64) ;;
        *) TARGETS+=("$name") ;;
    esac
done
for target in "${TARGETS[@]}"; do
    case "$target" in
        macosx-* | iphone*) name=lib$NAME.dylib ;;
        linux-* | android-*) name=lib$NAME.so ;;
        windows-*) name=$NAME.dll ;;
        *) echo "build_engines.sh: no package has an engine for $target" >&2 && exit 1 ;;
    esac
    bash "$HERE/build_library.sh" "$target" "$OUT/$target/$name"
    case "$NAME-$target" in
        cb2_c-macosx-* | cb2_c-linux-* | cb2_c-windows-*)
            bash "$HERE/build_library.sh" "$target" "$OUT/$target/libcb2_c.a"
            ;;
    esac
done
