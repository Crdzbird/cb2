#!/usr/bin/env bash
# Build the native dependencies of cb2_flutter for Android, libsodium,
# BLAKE3 and liboqs, with scripts/engine/build_deps.sh. The result is one
# prefix per ABI under build/android-deps of the plugin, the default
# CB2_DEPS_ROOT of the Android build, which links them into libcb2_c.so.
#
#   CB2_ANDROID_ABIS   the ABIs, comma separated; default
#                      arm64-v8a,armeabi-v7a,x86_64. Use the same list
#                      when building the app.
#   CB2_ANDROID_DEPS   where the prefixes go, instead of build/android-deps
#   CB2_PQ             OFF skips liboqs (cb2.local only); default ON.
#   ANDROID_NDK_HOME   the NDK; default the newest under
#                      $ANDROID_HOME/ndk (or $ANDROID_SDK_ROOT/ndk).
#
# Needs cmake, ninja and make.
set -euo pipefail
PLUGIN="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ROOT="$(cd "$PLUGIN/../../.." && pwd)"
OUT="${CB2_ANDROID_DEPS:-$PLUGIN/build/android-deps}"
export CB2_ENGINE_LIBS="libsodium blake3 liboqs"
[[ "${CB2_PQ:-ON}" != OFF ]] || CB2_ENGINE_LIBS="libsodium blake3"
IFS=', ' read -r -a abis <<< "${CB2_ANDROID_ABIS:-arm64-v8a,armeabi-v7a,x86_64}"
for abi in "${abis[@]}"; do
    bash "$ROOT/scripts/engine/build_deps.sh" "android-$abi" "$OUT/$abi" > /dev/null
done
echo "Android dependencies for ${abis[*]} in $OUT" >&2
