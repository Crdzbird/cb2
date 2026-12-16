#!/usr/bin/env bash
# Build cb2_c.xcframework for the iOS and macOS halves of cb2_flutter: for
# each slice the self-contained library of scripts/engine/build_library.sh,
# which exports the functions of cb2_c.h and nothing else, as the dynamic
# framework cb2_c.framework.
# Slices: iOS device (arm64), iOS simulator (arm64, x86_64) and macOS
# (arm64, x86_64). The result is copied to ios/cb2_flutter/Frameworks and
# macos/cb2_flutter/Frameworks, where the podspecs and the Swift packages
# vendor it. The dependencies are built once and kept in .engine-cache of
# the repository.
# Needs Xcode, cmake, ninja and make.
set -euo pipefail
PLUGIN="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ROOT="$(cd "$PLUGIN/../../.." && pwd)"
OUT="$PLUGIN/build/xcframework"
IOS_MIN="15.0"
MACOS_MIN="11.0"
VERSION="$(cat "$ROOT/VERSION")"

info_plist() {
    local platform="$1" min_key="$2" min="$3"
    cat <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key><string>en</string>
  <key>CFBundleExecutable</key><string>cb2_c</string>
  <key>CFBundleIdentifier</key><string>dev.cb2.cb2-c</string>
  <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
  <key>CFBundleName</key><string>cb2_c</string>
  <key>CFBundlePackageType</key><string>FMWK</string>
  <key>CFBundleShortVersionString</key><string>$VERSION</string>
  <key>CFBundleVersion</key><string>$VERSION</string>
  <key>CFBundleSupportedPlatforms</key><array><string>$platform</string></array>
  <key>$min_key</key><string>$min</string>
</dict>
</plist>
PLIST
}

flat_framework() {
    local name="$1" platform="$2"
    shift 2
    local fw="$OUT/$name/cb2_c.framework"
    rm -rf "$fw"
    mkdir -p "$fw/Headers"
    xcrun lipo -create "$@" -output "$fw/cb2_c"
    cp "$ROOT/bindings/c/include/cb2_c.h" "$fw/Headers/"
    info_plist "$platform" MinimumOSVersion "$IOS_MIN" > "$fw/Info.plist"
}

versioned_framework() {
    local name="$1"
    shift
    local fw="$OUT/$name/cb2_c.framework"
    rm -rf "$fw"
    mkdir -p "$fw/Versions/A/Headers" "$fw/Versions/A/Resources"
    xcrun lipo -create "$@" -output "$fw/Versions/A/cb2_c"
    cp "$ROOT/bindings/c/include/cb2_c.h" "$fw/Versions/A/Headers/"
    info_plist MacOSX LSMinimumSystemVersion "$MACOS_MIN" > "$fw/Versions/A/Resources/Info.plist"
    ln -s A "$fw/Versions/Current"
    ln -s Versions/Current/cb2_c "$fw/cb2_c"
    ln -s Versions/Current/Headers "$fw/Headers"
    ln -s Versions/Current/Resources "$fw/Resources"
}

LIBRARIES="$OUT/libraries"
for target in iphoneos-arm64 iphonesimulator-arm64 iphonesimulator-x86_64; do
    bash "$ROOT/scripts/engine/build_library.sh" "$target" "$LIBRARIES/$target" "@rpath/cb2_c.framework/cb2_c"
done
for target in macosx-arm64 macosx-x86_64; do
    bash "$ROOT/scripts/engine/build_library.sh" "$target" "$LIBRARIES/$target" \
        "@rpath/cb2_c.framework/Versions/A/cb2_c"
done
flat_framework ios iPhoneOS "$LIBRARIES/iphoneos-arm64"
flat_framework ios-simulator iPhoneSimulator "$LIBRARIES/iphonesimulator-arm64" "$LIBRARIES/iphonesimulator-x86_64"
versioned_framework macos "$LIBRARIES/macosx-arm64" "$LIBRARIES/macosx-x86_64"

rm -rf "$OUT/cb2_c.xcframework"
xcodebuild -create-xcframework \
    -framework "$OUT/ios/cb2_c.framework" \
    -framework "$OUT/ios-simulator/cb2_c.framework" \
    -framework "$OUT/macos/cb2_c.framework" \
    -output "$OUT/cb2_c.xcframework" > /dev/null

for platform in ios macos; do
    rm -rf "$PLUGIN/$platform/cb2_flutter/Frameworks"
    mkdir -p "$PLUGIN/$platform/cb2_flutter/Frameworks"
    cp -R "$OUT/cb2_c.xcframework" "$PLUGIN/$platform/cb2_flutter/Frameworks/"
done
echo "cb2_c.xcframework in ios/cb2_flutter/Frameworks and macos/cb2_flutter/Frameworks" >&2
