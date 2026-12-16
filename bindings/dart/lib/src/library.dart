import 'dart:ffi';
import 'dart:io';

import 'package:cb2/src/ffi/bundled_engine.dart';
import 'package:cb2/src/ffi/loaded.dart';

/// Locates and opens the cb2 C library once for the whole isolate.
///
/// The environment variable CB2_C_LIBRARY wins when set. Otherwise it is
/// the engine the build hook of this package bundled, then each of
/// [candidates] in turn, and when none opens the symbols are looked up in
/// the running process, which is where a statically linked build puts
/// them. With [preferBundled] CB2_C_LIBRARY is only tried after those.
final class Cb2Library {
  const Cb2Library._();

  /// The base name of the shared library, without prefix or extension.
  ///
  /// Set it before the first call into cb2; the library is opened once.
  /// With another name than this one the bundled engine is not used.
  static String name = _engine;

  static const String _engine = 'cb2_c';

  /// Whether the bundled engine wins over CB2_C_LIBRARY, so that the
  /// environment of an app cannot swap the library it ships. cb2_flutter
  /// sets it.
  static bool preferBundled = false;

  /// Where Flutter serves the browser engine; see [engineUrl].
  static const String bundledEngine = 'assets/packages/cb2/js/src/cb2.js';

  /// Not used outside a browser, where the API runs over the C library;
  /// kept so that code which points the browser engine elsewhere
  /// compiles on every platform.
  static String engineUrl = const String.fromEnvironment(
    'CB2_WEB_ENGINE',
    defaultValue: bundledEngine,
  );

  /// Whether a call has opened the library in this isolate.
  static bool get isLoaded => _loaded;

  static bool _loaded = false;

  /// Opens the library now, so that a missing library fails here rather
  /// than at the first call. Calls work without it outside a browser; in
  /// a browser, where the same method fetches the WebAssembly engine,
  /// it must be awaited first.
  static Future<void> load() async {
    bindings.core.version();
  }

  /// Opens the library following the rules of this class.
  static DynamicLibrary open() {
    final library = _open();
    _loaded = true;
    return library;
  }

  static DynamicLibrary _open() {
    final fromEnvironment = Platform.environment['CB2_C_LIBRARY'] ?? '';
    if (fromEnvironment.isNotEmpty && !preferBundled) {
      return DynamicLibrary.open(fromEnvironment);
    }
    final bundled = name == _engine ? openBundledEngine() : null;
    if (bundled != null) return bundled;
    for (final candidate in candidates()) {
      try {
        return DynamicLibrary.open(candidate);
      } on ArgumentError {
        continue;
      }
    }
    if (fromEnvironment.isNotEmpty) {
      return DynamicLibrary.open(fromEnvironment);
    }
    return DynamicLibrary.process();
  }

  /// The file names tried for [name] on the current platform, in order:
  /// cb2_c.framework/cb2_c then libcb2_c.dylib on iOS and macOS,
  /// cb2_c.dll on Windows, libcb2_c.so elsewhere.
  static List<String> candidates() {
    if (Platform.isIOS || Platform.isMacOS) {
      return ['$name.framework/$name', 'lib$name.dylib'];
    }
    if (Platform.isWindows) {
      return ['$name.dll', 'lib$name.dll'];
    }
    return ['lib$name.so'];
  }
}
