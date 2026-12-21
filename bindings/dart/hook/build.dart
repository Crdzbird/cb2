import 'dart:io';

import 'package:code_assets/code_assets.dart';
import 'package:hooks/hooks.dart';

/// Hands the engine of the target to the Dart or Flutter tooling, which
/// bundles it with the program.
///
/// The engines are in the directory engines of this package. An app can
/// name another one that is laid out the same way, in its pubspec.yaml:
///
/// ```yaml
/// hooks:
///   user_defines:
///     cb2:
///       engines: path/to/engines
/// ```
///
/// A platform cb2 has no engine for gets none, and CB2_C_LIBRARY names the
/// library there.
void main(List<String> arguments) => build(arguments, _addEngine);

Future<void> _addEngine(BuildInput input, BuildOutputBuilder output) async {
  if (!input.config.buildCodeAssets) return;
  final path = engineFile(input.config.code);
  if (path == null) return;
  final places = [
    ?input.userDefines.path('engines'),
    input.packageRoot.resolve('engines'),
    input.packageRoot.resolve('../../engines'),
  ];
  for (final place in places) {
    final file = File.fromUri(Uri.file('${place.toFilePath()}/$path'));
    if (!file.existsSync()) continue;
    output.dependencies.add(file.uri);
    output.assets.code.add(
      CodeAsset(
        package: input.packageName,
        name: engineAsset,
        linkMode: DynamicLoadingBundled(),
        file: file.uri,
      ),
    );
    return;
  }
  throw BuildError(
    message:
        'cb2 has no engine $path in ${places.join(', ')}. The published '
        'package has it; in a checkout of the repository, run '
        'scripts/engine/build_engines.sh ${path.split('/').first}.',
  );
}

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
