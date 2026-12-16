#!/usr/bin/env bash
# Builds Cb2C.xcframework: the C ABI of cb2 (bindings/c) with libsodium,
# BLAKE3 and liboqs inside, for macOS (arm64, x86_64), iOS (arm64) and the
# iOS simulator (arm64, x86_64). Each slice is the static library of
# scripts/engine/build_library.sh: one object whose only visible symbols
# are the functions of cb2_c.h, so an app can link another libsodium next
# to it and takes in only what it calls.
#
# With CB2_XCFRAMEWORK_WATCHOS=1 it also builds watchOS 10 slices: the
# device as one fat archive of arm64_32 (Series 4 to 8, SE, Ultra 1: 64-bit
# registers, 32-bit pointers) and arm64 (the newer watches), and the
# simulator for arm64. Without it the output is what it always was.
#
# The headers sit in Headers/CCb2 so the module map never collides with the
# one of another static XCFramework in the same app.
#
# usage: build-xcframework.sh [output] (default bindings/swift/Cb2C.xcframework)
# environment: CB2_XCFRAMEWORK_WATCHOS (1 adds the watchOS slices; default 0)
#              CB2_ENGINE_CACHE (where the dependencies are kept; default
#              .engine-cache of the repository)
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PACKAGE="$(cd "$HERE/.." && pwd)"
ROOT="$(cd "$PACKAGE/../.." && pwd)"
OUT="${1:-$PACKAGE/Cb2C.xcframework}"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK:?}"' EXIT
SDKS=(macosx iphoneos iphonesimulator)
[[ "${CB2_XCFRAMEWORK_WATCHOS:-0}" != 1 ]] || SDKS+=(watchos watchsimulator)

architectures() {
    case "$1" in
        macosx | iphonesimulator) echo "arm64 x86_64" ;;
        watchos) echo "arm64_32 arm64" ;;
        *) echo arm64 ;;
    esac
}

HEADERS="$WORK/headers"
mkdir -p "$HEADERS/CCb2"
cp "$ROOT/bindings/c/include/cb2_c.h" "$HEADERS/CCb2/"
cat > "$HEADERS/CCb2/module.modulemap" << 'EOF'
module CCb2 {
    header "cb2_c.h"
    link "c++"
    export *
}
EOF

LIBRARIES=()
for sdk in "${SDKS[@]}"; do
    slices=()
    for arch in $(architectures "$sdk"); do
        bash "$ROOT/scripts/engine/build_library.sh" "$sdk-$arch" "$WORK/$sdk-$arch.a"
        slices+=("$WORK/$sdk-$arch.a")
    done
    mkdir -p "$WORK/$sdk"
    xcrun lipo -create "${slices[@]}" -output "$WORK/$sdk/libcb2_c.a"
    LIBRARIES+=(-library "$WORK/$sdk/libcb2_c.a" -headers "$HEADERS")
done

rm -rf "${OUT:?}"
xcodebuild -create-xcframework "${LIBRARIES[@]}" -output "$OUT" > /dev/null
echo "==> $OUT" >&2
for lib in "$OUT"/*/libcb2_c.a; do
    echo "$(basename "$(dirname "$lib")"): $(xcrun lipo -archs "$lib")"
done
