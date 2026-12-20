#!/usr/bin/env bash
# Builds the cb2 Android AAR and publishes it to the Maven repository of
# this module, build/maven, as io.github.crdzbird:cb2-android:<version>.
#
# 1. libcb2_jni.so for arm64-v8a, armeabi-v7a and x86_64, the one native
#    library of the AAR, with scripts/engine/build_library.sh, which checks
#    its exports, what it needs, its page alignment and its size;
# 2. the AAR with Gradle: those libraries, the Java API of
#    bindings/java/cb2 and the Kotlin extensions of bindings/java/cb2-kotlin;
# 3. a check that the AAR holds these libraries, unchanged, and no other,
#    and the licences.
#
# environment: ANDROID_HOME (default ~/Library/Android/sdk on macOS), an
# SDK with an NDK; ANDROID_NDK_HOME names one NDK, else the newest is used.
set -euo pipefail
MODULE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ROOT="$(cd "$MODULE/../.." && pwd)"
ENGINES="$MODULE/build/engines"
SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Library/Android/sdk}}"
if [[ ! -d "$SDK" ]]; then
    echo "no Android SDK at $SDK: set ANDROID_HOME" >&2
    exit 1
fi
export ANDROID_HOME="$SDK"

for abi in arm64-v8a armeabi-v7a x86_64; do
    bash "$ROOT/scripts/engine/build_library.sh" "android-$abi" "$ENGINES/$abi/libcb2_jni.so"
done

echo "sdk.dir=$SDK" > "$MODULE/local.properties"
(cd "$MODULE" && CB2_ANDROID_ENGINES="$ENGINES" ./gradlew --no-daemon --quiet \
    assembleRelease publishReleasePublicationToLocalRepository)

VERSION="$(sed -n 's/^cb2.version=//p' "$MODULE/gradle.properties")"
AAR="$MODULE/build/maven/io/github/crdzbird/cb2-android/$VERSION/cb2-android-$VERSION.aar"
UNPACKED="$MODULE/build/aar-check"
rm -rf "${UNPACKED:?}"
mkdir -p "$UNPACKED"
unzip -q "$AAR" -d "$UNPACKED"
diff -r "$ENGINES" "$UNPACKED/jni"
for name in LICENSE THIRD_PARTY_NOTICES.txt; do
    cmp "$ROOT/$name" "$UNPACKED/assets/cb2/$name"
done
echo "$AAR: $(wc -c < "$AAR" | tr -d ' ') bytes"
echo "Maven repository: $MODULE/build/maven (io.github.crdzbird:cb2-android:$VERSION)"
