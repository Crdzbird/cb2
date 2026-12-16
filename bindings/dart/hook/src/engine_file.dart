import 'package:code_assets/code_assets.dart';

/// The name of the code asset the engine is bundled as.
const String engineAsset = 'cb2_c';

/// Where the engine of a target is within a directory of engines, as
/// scripts/engine/build_engines.sh lays it out, or null when cb2 has none.
String? engineFile(CodeConfig config) =>
    switch ((config.targetOS, config.targetArchitecture)) {
      (OS.macOS, Architecture.arm64) => 'macosx-arm64/libcb2_c.dylib',
      (OS.macOS, Architecture.x64) => 'macosx-x86_64/libcb2_c.dylib',
      (OS.iOS, final architecture) => _ios(config.iOS.targetSdk, architecture),
      (OS.linux, Architecture.arm64) => 'linux-aarch64/libcb2_c.so',
      (OS.linux, Architecture.x64) => 'linux-x86_64/libcb2_c.so',
      (OS.windows, Architecture.x64) => 'windows-x86_64/cb2_c.dll',
      (OS.android, Architecture.arm64) => 'android-arm64-v8a/libcb2_c.so',
      (OS.android, Architecture.arm) => 'android-armeabi-v7a/libcb2_c.so',
      (OS.android, Architecture.x64) => 'android-x86_64/libcb2_c.so',
      _ => null,
    };

String? _ios(IOSSdk sdk, Architecture architecture) =>
    switch ((sdk, architecture)) {
      (IOSSdk.iPhoneOS, _) => 'iphoneos-arm64/libcb2_c.dylib',
      (_, Architecture.arm64) => 'iphonesimulator-arm64/libcb2_c.dylib',
      (_, Architecture.x64) => 'iphonesimulator-x86_64/libcb2_c.dylib',
      _ => null,
    };
