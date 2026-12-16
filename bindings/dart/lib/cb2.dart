/// Dart bindings for cb2, the post-quantum token library.
///
/// Outside a browser the API runs over the C ABI through dart:ffi, in the
/// engine this package bundles with the program. `Cb2Library` says how to
/// use another one.
///
/// In a browser the same API runs over the WebAssembly build of the C ABI
/// that the JavaScript binding ships. Await `Cb2Library.load()` once
/// before the first call; until it completes every call throws a
/// `Cb2Exception` named unavailable.
library;

export 'package:cb2/src/cb2_native.dart'
    if (dart.library.js_interop) 'package:cb2/src/cb2_web.dart';
