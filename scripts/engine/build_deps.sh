#!/usr/bin/env bash
# Builds the static libraries a cb2 engine links, libsodium, BLAKE3 and
# liboqs (ML-DSA-65 and ML-KEM-768 only, no OpenSSL), from the hash-pinned
# sources of pins.sh into one prefix for one target.
#
# usage: build_deps.sh <target> [prefix]
#
#   native                    this machine, Linux or macOS
#   linux-x86_64              Linux, inside the container of pins.sh, where
#   linux-aarch64             build_library.sh starts this script
#   macosx-<arch>             Apple platforms, named after their SDK:
#   iphoneos-arm64            arm64, x86_64 and, for watchos, arm64_32
#   iphonesimulator-<arch>
#   watchos-<arch>
#   watchsimulator-arm64
#   android-<abi>             arm64-v8a, armeabi-v7a, x86_64 (API 24)
#   windows-x86_64            cross-compiled with MinGW-w64
#   wasm32                    Emscripten
#
# The prefix defaults to prefix/<target> of the cache and is printed on
# standard output.
#
# environment:
#   CB2_ENGINE_LIBS   the libraries to build; default "libsodium blake3 liboqs"
#   CB2_ENGINE_CACHE  sources, logs and prefixes; default .engine-cache of
#                     the repository
#   ANDROID_NDK_HOME  the NDK; default the newest under $ANDROID_HOME/ndk
#
# A prefix records what it was built from in cb2-engine.txt. A run that
# finds the same record does nothing; with another record the prefix is
# built again. A directory that has files but no record is not one of
# ours, and the script stops instead of touching it.
# Needs curl, cmake and make; ninja is used when it is there.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
TARGET="${1:?usage: build_deps.sh <target> [prefix]}"
CACHE="${CB2_ENGINE_CACHE:-$ROOT/.engine-cache}"
mkdir -p "$CACHE/src" "$CACHE/logs" "${2:-$CACHE/prefix/$TARGET}"
CACHE="$(cd "$CACHE" && pwd)"
PREFIX="$(cd "${2:-$CACHE/prefix/$TARGET}" && pwd)"
LIBS="${CB2_ENGINE_LIBS:-libsodium blake3 liboqs}"
JOBS="$(getconf _NPROCESSORS_ONLN 2> /dev/null || echo 4)"
SECTIONS="-ffunction-sections -fdata-sections"
NO_UNWIND="-fno-unwind-tables -fno-asynchronous-unwind-tables"
# shellcheck source=pins.sh
source "$HERE/pins.sh"
# shellcheck source=targets.sh
source "$HERE/targets.sh"

die() {
    echo "build_deps.sh: $1" >&2
    exit 1
}

sha256() {
    if command -v sha256sum > /dev/null; then sha256sum "$@"; else shasum -a 256 "$@"; fi | cut -d' ' -f1
}

CONFIGURE_ENV=()
CONFIGURE_WITH=()
CONFIGURE_ARGS=(--disable-shared --enable-static --with-pic --disable-dependency-tracking)
CMAKE_WITH=()
GENERATOR=Ninja
command -v ninja > /dev/null || GENERATOR="Unix Makefiles"
CMAKE_ARGS=(-G "$GENERATOR" -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF
    -DCMAKE_POSITION_INDEPENDENT_CODE=ON -DCMAKE_INSTALL_LIBDIR=lib)
BLAKE3_ARGS=()
LIBOQS_ARGS=()

# One build for every processor of the architecture, with no code beyond
# its baseline.
portable_liboqs() {
    LIBOQS_ARGS=(-DOQS_DIST_BUILD=OFF -DOQS_OPT_TARGET=generic -DOQS_PERMIT_UNSUPPORTED_ARCHITECTURE=ON)
}

# The same for arm64, whose baseline has NEON: the assembly liboqs has for
# it signs almost twice as fast as the C code. liboqs looks for NEON only
# when it builds for the machine it runs on, and offers the assembly only
# on systems named Linux or Darwin, so both are named here.
arm64_liboqs() {
    portable_liboqs
    LIBOQS_ARGS+=(-DOQS_USE_ARM_NEON_INSTRUCTIONS=ON -DOQS_ENABLE_SIG_ml_dsa_65_aarch64=ON
        -DOQS_ENABLE_SIG_ml_dsa_65_extmu_aarch64=ON -DOQS_ENABLE_KEM_ml_kem_768_aarch64=ON)
}

# The baseline plus AVX2 code that is chosen when the program runs.
dispatching_liboqs() {
    LIBOQS_ARGS=(-DOQS_DIST_BUILD=ON)
}

target_native() {
    CONFIGURE_ENV=(CFLAGS="-O2 $SECTIONS")
    CMAKE_ARGS+=(-DCMAKE_C_FLAGS="$SECTIONS")
    case "$(uname -m)" in
        x86_64) dispatching_liboqs ;;
        aarch64 | arm64) arm64_liboqs ;;
        *) portable_liboqs ;;
    esac
}

# liboqs does not know the processor name given for arm64_32, which has
# 64-bit registers and 32-bit pointers, so it leaves out its aarch64 code,
# which assumes 64-bit pointers.
target_apple() {
    local sdk="${TARGET%%-*}" arch="${TARGET#*-}" system=iOS min triple sysroot host=aarch64
    case "$sdk" in
        macosx) system=Darwin ;;
        watch*) system=watchOS ;;
    esac
    triple="$(apple_triple "$TARGET")"
    min="$(echo "$triple" | sed -E 's/.*-apple-[a-z]+([0-9.]+).*/\1/')"
    sysroot="$(xcrun --sdk "$sdk" --show-sdk-path)"
    [[ "$arch" == x86_64 ]] && host=x86_64
    CONFIGURE_ENV=(CC="$(xcrun -f clang)" CFLAGS="-O2 -target $triple -isysroot $sysroot"
        LDFLAGS="-target $triple -isysroot $sysroot")
    CONFIGURE_ARGS+=(--host="$host-apple-darwin")
    CMAKE_ARGS+=(-DCMAKE_SYSTEM_NAME="$system" -DCMAKE_SYSTEM_PROCESSOR="$arch"
        -DCMAKE_OSX_SYSROOT="$sysroot" -DCMAKE_OSX_ARCHITECTURES="$arch" -DCMAKE_OSX_DEPLOYMENT_TARGET="$min"
        -DCMAKE_C_FLAGS="-target $triple" -DCMAKE_ASM_FLAGS="-target $triple")
    portable_liboqs
    BLAKE3_ARGS=(-DBLAKE3_SIMD_TYPE=neon-intrinsics)
    case "$arch" in
        x86_64) BLAKE3_ARGS=(-DBLAKE3_SIMD_TYPE=none) ;;
        arm64) arm64_liboqs ;;
        arm64_32) LIBOQS_ARGS+=(-DCMAKE_SYSTEM_PROCESSOR=armv8-ilp32) ;;
    esac
}

# No exception ever passes through the C code of the three libraries, so on
# Android, where the unwind tables would ship, they are left out.
target_android() {
    local abi="${TARGET#android-}" triple ndk bin simd=none
    ndk="$(find_ndk)"
    bin="$(echo "$ndk"/toolchains/llvm/prebuilt/*/bin)"
    case "$abi" in
        arm64-v8a) triple=aarch64-linux-android simd=neon-intrinsics ;;
        armeabi-v7a) triple=armv7a-linux-androideabi ;;
        x86_64) triple=x86_64-linux-android ;;
        *) die "unsupported ABI $abi" ;;
    esac
    CONFIGURE_ENV=(CC="$bin/${triple}24-clang" AR="$bin/llvm-ar" RANLIB="$bin/llvm-ranlib"
        CFLAGS="-O2 -fPIC $SECTIONS $NO_UNWIND")
    CONFIGURE_ARGS+=(--host="${triple/armv7a/arm}")
    CMAKE_ARGS+=(-DCMAKE_TOOLCHAIN_FILE="$ndk/build/cmake/android.toolchain.cmake"
        -DANDROID_ABI="$abi" -DANDROID_PLATFORM=android-24 -DCMAKE_C_FLAGS="$SECTIONS $NO_UNWIND")
    BLAKE3_ARGS=(-DBLAKE3_SIMD_TYPE="$simd")
    portable_liboqs
    [[ "$abi" != arm64-v8a ]] || arm64_liboqs
}

# liboqs has no assembly for Windows. GCC does not align the stack there as
# AVX2 code needs, which libsodium has, so the assembler is told to use the
# moves that work at any address.
target_windows() {
    local tool=x86_64-w64-mingw32 moves=-Wa,-muse-unaligned-vector-move
    command -v "$tool-g++" > /dev/null || die "no $tool-g++; install MinGW-w64"
    CONFIGURE_ENV=(CFLAGS="-O2 $SECTIONS $moves")
    CONFIGURE_ARGS+=(--host="$tool")
    CMAKE_ARGS+=(-DCMAKE_SYSTEM_NAME=Windows -DCMAKE_SYSTEM_PROCESSOR=x86_64
        -DCMAKE_C_COMPILER="$tool-gcc" -DCMAKE_CXX_COMPILER="$tool-g++" -DCMAKE_RC_COMPILER="$tool-windres"
        -DCMAKE_C_FLAGS="$SECTIONS $moves")
    BLAKE3_ARGS=(-DBLAKE3_SIMD_TYPE=none)
    portable_liboqs
}

target_wasm32() {
    command -v emcc > /dev/null || die "no emcc; install Emscripten"
    CONFIGURE_WITH=(emconfigure)
    CMAKE_WITH=(emcmake)
    CONFIGURE_ARGS+=(--host=wasm32-unknown-emscripten --disable-ssp --disable-asm --without-pthreads)
    BLAKE3_ARGS=(-DBLAKE3_SIMD_TYPE=none)
    portable_liboqs
    LIBOQS_ARGS+=(-DCMAKE_C_FLAGS_RELEASE="-Os -DNDEBUG")
}

case "$TARGET" in
    native) target_native ;;
    linux-x86_64 | linux-aarch64)
        [[ "$(uname -s)-$(uname -m)" == "Linux-${TARGET#linux-}" ]] || die "$TARGET needs its own system"
        target_native
        ;;
    wasm32) target_wasm32 ;;
    macosx-arm64 | macosx-x86_64 | iphoneos-arm64 | iphonesimulator-arm64 | iphonesimulator-x86_64 | \
        watchos-arm64 | watchos-arm64_32 | watchsimulator-arm64) target_apple ;;
    android-*) target_android ;;
    windows-x86_64) target_windows ;;
    *) die "unknown target $TARGET" ;;
esac

RECIPE="$(cat "$HERE/pins.sh" "$HERE/targets.sh" "$HERE/build_deps.sh" | sha256)"
RECORD="target $TARGET
libraries $LIBS
recipe $RECIPE
options ${CONFIGURE_ENV[*]-} ${CMAKE_ARGS[*]}"
NOTE="$PREFIX/cb2-engine.txt"
if [[ -f "$NOTE" && "$(cat "$NOTE")" == "$RECORD" ]]; then
    echo "$PREFIX"
    exit 0
fi
if [[ ! -f "$NOTE" && -n "$(ls -A "$PREFIX")" ]]; then
    die "$PREFIX has files without a cb2-engine.txt, so they are not from this script; if it is an old build, move it away"
fi
echo "unfinished" > "$NOTE"
rm -rf "${PREFIX:?}/lib" "${PREFIX:?}/include"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK:?}"' EXIT

logged() {
    local log="$CACHE/logs/$TARGET-$1.log"
    shift
    "$@" > "$log" 2>&1 || { tail -60 "$log" >&2; die "failed, see $log"; }
}

unpack() {
    local name="$1" version="$2" sha="$3" url="$4"
    local file="$CACHE/src/$name-$version.tar.gz"
    if [[ ! -f "$file" || "$(sha256 "$file")" != "$sha" ]]; then
        curl -fsSL --retry 3 -o "$WORK/$name.tar.gz" "$url"
        [[ "$(sha256 "$WORK/$name.tar.gz")" == "$sha" ]] || die "checksum mismatch for $url"
        mv "$WORK/$name.tar.gz" "$file"
    fi
    mkdir "$WORK/$name"
    tar -xf "$file" -C "$WORK/$name" --strip-components=1
    echo "==> $name $version ($TARGET)" >&2
}

cmake_library() {
    local name="$1" source="$2"
    shift 2
    logged "$name-configure" ${CMAKE_WITH[@]+"${CMAKE_WITH[@]}"} cmake -S "$source" -B "$WORK/$name-build" \
        "${CMAKE_ARGS[@]}" -DCMAKE_INSTALL_PREFIX="$PREFIX" "$@"
    logged "$name-build" cmake --build "$WORK/$name-build" --target install -j"$JOBS"
}

build_libsodium() {
    unpack libsodium "$LIBSODIUM_VERSION" "$LIBSODIUM_SHA256" "$LIBSODIUM_URL"
    cd "$WORK/libsodium"
    logged libsodium-configure env ${CONFIGURE_ENV[@]+"${CONFIGURE_ENV[@]}"} \
        ${CONFIGURE_WITH[@]+"${CONFIGURE_WITH[@]}"} ./configure "${CONFIGURE_ARGS[@]}" --prefix="$PREFIX"
    logged libsodium-build make -j"$JOBS" install
    cd "$ROOT"
}

build_blake3() {
    unpack blake3 "$BLAKE3_VERSION" "$BLAKE3_SHA256" "$BLAKE3_URL"
    cmake_library blake3 "$WORK/blake3/c" ${BLAKE3_ARGS[@]+"${BLAKE3_ARGS[@]}"}
}

build_liboqs() {
    unpack liboqs "$LIBOQS_VERSION" "$LIBOQS_SHA256" "$LIBOQS_URL"
    cmake_library liboqs "$WORK/liboqs" -DOQS_BUILD_ONLY_LIB=ON -DOQS_USE_OPENSSL=OFF \
        -DOQS_MINIMAL_BUILD="SIG_ml_dsa_65;KEM_ml_kem_768" "${LIBOQS_ARGS[@]}"
}

for library in $LIBS; do
    case "$library" in
        libsodium) build_libsodium ;;
        blake3) build_blake3 ;;
        liboqs) build_liboqs ;;
        *) die "unknown library $library" ;;
    esac
done
echo "$RECORD" > "$NOTE"
echo "$PREFIX"
