import 'dart:ffi';

/// What dladdr says about an address, the struct Dl_info of dlfcn.h.
final class SymbolOrigin extends Struct {
  /// The path of the library the address is in.
  external Pointer<Char> library;

  /// Where that library is loaded.
  external Pointer<Void> base;

  /// The name of the symbol next to the address.
  external Pointer<Char> symbol;

  /// The address of that symbol.
  external Pointer<Void> address;
}
