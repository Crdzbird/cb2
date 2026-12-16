#!/usr/bin/env bash
# Builds the cb2 Android AAR and publishes it to the Maven repository of
# this module, build/maven, as com.cipherbird:cb2-android:<version>.
#
# 1. libsodium, BLAKE3 and liboqs for arm64-v8a, armeabi-v7a and x86_64,
#    from the hash-pinned tarballs, with
#    bindings/flutter/cb2_flutter/tool/build_android_deps.sh, into
#    build/android-deps (skipped per library once built);
# 2. the AAR with Gradle: libcb2_c.so and libcb2_jni.so for each ABI, the
#    Java API of bindings/java/cb2 and the Kotlin extensions of
#    bindings/java/cb2-kotlin;
# 3. a check of every packaged library: libcb2_c.so exports exactly the
#    cb2_* functions of cb2_c.h, libcb2_jni.so only JNI_OnLoad,
#    JNI_OnUnload and the native methods of com.cipherbird.cb2.Native,
#    neither needs libc++_shared.so, and every LOAD segment is aligned to
#    16 KB.
#
# environment: ANDROID_HOME (default ~/Library/Android/sdk on macOS), the
# SDK with NDK 30.0.16248370 and CMake 3.22.1 installed.
set -euo pipefail
MODULE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ROOT="$(cd "$MODULE/../.." && pwd)"
# shellcheck source=../../../scripts/engine/targets.sh
source "$ROOT/scripts/engine/targets.sh"
NDK_VERSION="30.0.16248370"
SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
if [[ -z "$SDK" && "$(uname -s)" == "Darwin" ]]; then
    SDK="$HOME/Library/Android/sdk"
fi
if [[ -z "$SDK" || ! -d "$SDK/ndk/$NDK_VERSION" ]]; then
    echo "no NDK $NDK_VERSION under '$SDK': set ANDROID_HOME to an SDK that has it" >&2
    exit 1
fi
NDK="$SDK/ndk/$NDK_VERSION"
BIN="$(ls -d "$NDK"/toolchains/llvm/prebuilt/*)/bin"

ANDROID_NDK_HOME="$NDK" CB2_ANDROID_DEPS="$MODULE/build/android-deps" \
    CB2_ANDROID_ABIS=arm64-v8a,armeabi-v7a,x86_64 CB2_PQ=ON \
    "$ROOT/bindings/flutter/cb2_flutter/tool/build_android_deps.sh"

echo "sdk.dir=$SDK" > "$MODULE/local.properties"
(cd "$MODULE" && ./gradlew --no-daemon --quiet assembleRelease publishReleasePublicationToLocalRepository)

VERSION="$(sed -n 's/^cb2.version=//p' "$MODULE/gradle.properties")"
AAR="$MODULE/build/maven/com/cipherbird/cb2-android/$VERSION/cb2-android-$VERSION.aar"
UNPACKED="$MODULE/build/aar-check"
rm -rf "$UNPACKED"
mkdir -p "$UNPACKED"
unzip -q "$AAR" 'jni/*' -d "$UNPACKED"

c_api="$(cb2_functions "$ROOT")"
jni_api="$( (printf 'JNI_OnLoad\nJNI_OnUnload\n'
    sed -nE 's/^ *static native [^ ]+ ([A-Za-z0-9]+)\(.*/Java_com_cipherbird_cb2_Native_\1/p' \
        "$ROOT/bindings/java/cb2/src/main/java/com/cipherbird/cb2/Native.java") | sort -u)"

check() {
    local lib="$1" expected="$2" exported needed align
    exported="$("$BIN/llvm-nm" -D --defined-only "$lib" | awk '{ print $3 }' | sort -u)"
    if [[ "$exported" != "$expected" ]]; then
        echo "$lib exports other symbols than expected:" >&2
        diff <(echo "$exported") <(echo "$expected") >&2 || true
        exit 1
    fi
    needed="$("$BIN/llvm-readelf" -d "$lib" | sed -nE 's/.*\(NEEDED\).*\[(.*)\]/\1/p' | tr '\n' ' ')"
    if [[ "$needed" == *"c++_shared"* ]]; then
        echo "$lib needs libc++_shared.so" >&2
        exit 1
    fi
    align="$("$BIN/llvm-readelf" -lW "$lib" | awk '$1 == "LOAD" { print $NF }' | sort -u | tr '\n' ' ')"
    if [[ "$align" != "0x4000 " ]]; then
        echo "$lib: LOAD segments aligned to $align, not 0x4000" >&2
        exit 1
    fi
    echo "$(basename "$(dirname "$lib")")/$(basename "$lib"): $(echo "$expected" | wc -l | tr -d ' ') exports," \
        "needs ${needed% }, LOAD aligned to 0x4000, $(wc -c < "$lib" | tr -d ' ') bytes"
}

for abi in arm64-v8a armeabi-v7a x86_64; do
    check "$UNPACKED/jni/$abi/libcb2_c.so" "$c_api"
    bash "$ROOT/scripts/engine/check_size.sh" "android-$abi" "$UNPACKED/jni/$abi/libcb2_c.so"
    check "$UNPACKED/jni/$abi/libcb2_jni.so" "$jni_api"
done
echo "$AAR"
echo "Maven repository: $MODULE/build/maven (com.cipherbird:cb2-android:$VERSION)"
