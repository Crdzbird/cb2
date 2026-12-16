import 'dart:io';

import 'package:code_assets/code_assets.dart';
import 'package:hooks/hooks.dart';

import 'src/engine_file.dart';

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
