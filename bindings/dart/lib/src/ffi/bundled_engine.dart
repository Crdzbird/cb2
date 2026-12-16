import 'dart:ffi';
import 'dart:io';

import 'package:cb2/src/ffi/symbol_origin.dart';
import 'package:ffi/ffi.dart';

@Native<Pointer<Char> Function()>(
  symbol: 'cb2_version',
  assetId: 'package:cb2/cb2_c',
)
external Pointer<Char> _version();

/// The engine hook/build.dart had bundled with the program, or null when
/// there is none for this platform.
DynamicLibrary? openBundledEngine() {
  try {
    _version();
  } on ArgumentError {
    return null;
  }
  if (Platform.isMacOS || Platform.isIOS) {
    return DynamicLibrary.open(_loadedPath());
  }
  return DynamicLibrary.open(Platform.isWindows ? 'cb2_c.dll' : 'libcb2_c.so');
}

/// The path of the engine, which macOS needs to open it once more; the
/// other systems find a library that is loaded by its name.
String _loadedPath() => using((arena) {
  final origin = arena<SymbolOrigin>();
  final dladdr = DynamicLibrary.process()
      .lookupFunction<
        Int Function(Pointer<Void>, Pointer<SymbolOrigin>),
        int Function(Pointer<Void>, Pointer<SymbolOrigin>)
      >('dladdr');
  final version = Native.addressOf<NativeFunction<Pointer<Char> Function()>>(
    _version,
  );
  if (dladdr(version.cast(), origin) == 0) {
    throw StateError('cb2: the loaded engine has no path');
  }
  return origin.ref.library.cast<Utf8>().toDartString();
});
