# Changelog

What changed in cb2 itself, in its C library and in every package. The
packages for JavaScript, Dart, Flutter, .NET, Rust and PHP also have a changelog of
their own with the details of each:
[JavaScript](bindings/js/CHANGELOG.md), [Dart](bindings/dart/CHANGELOG.md),
[Flutter](bindings/flutter/cb2_flutter/CHANGELOG.md),
[.NET](bindings/dotnet/CHANGELOG.md), [Rust](bindings/rust/CHANGELOG.md),
[PHP](bindings/php/CHANGELOG.md).

## 0.5.0, not released yet

The token formats are the same: every token and key string made before
opens, and every committed test vector is unchanged.

### Every package

- One version for cb2 and all its packages, the one in `VERSION`.
- The package is all there is to install. Each one brings its engine, the
  C library with libsodium, BLAKE3 and liboqs inside; before, the Java,
  Go, Python and Dart packages needed those libraries on the machine.
- The engines are smaller, and tokens with claims take less time: against
  0.1.0, opening is 14 percent faster for `cb2.local` and 30 for
  `cb3.local`, signing 18 and verifying 16. Measurements are in
  [docs/VERIFICATION.md](docs/VERIFICATION.md).
- Large raw messages are slower on ARM processors in the packages that
  used to link OpenSSL: by about 10 percent at 1 KiB and 55 at 64 KiB. The
  engine has no OpenSSL inside and uses libsodium's ChaCha20. C++ programs
  that build with OpenSSL are not affected.
- libsodium 1.0.22, BLAKE3 1.8.9 and liboqs 0.17.0, from sources pinned by
  checksum in `scripts/engine/pins.sh`.

### With OAuth and JWT

- `cb2-oauth`, a new package for servers in JavaScript, Python, Java and
  Kotlin, C#, Go, Rust and PHP. It exchanges the JWT of a login provider for a cb2
  token, answers introspection for cb2 access tokens, and hands out a JWT
  for a cb2 token. One object, `Bridge`, does all of it in one call each, has
  the settings of Google, Auth0, Entra and Keycloak, and takes a function that
  changes a token on the way.
  [docs/OAUTH.md](docs/OAUTH.md) has the examples and the specification, and
  one page of the site follows a token through all of it. The engine has no
  JWT code in it.

### Safety

- The bindings read rules strictly. An unknown name, a value of the wrong
  type or a number out of range is an `argument` error; it used to skip
  the check. Code that passes such a rule stops working and has to be
  corrected.
- Keys stay in locked memory when they are moved, and proof keys, opened
  claims and opened messages are wiped when they are no longer needed.
- Reading the key id of a token that is not verified yet is bounded by the
  size limit of tokens.
- `Rfc3339::format` read past its buffer for years beyond 99,999,999,999.
  Only an issuer using the C++ API with such a time could reach it.

### C++ and C

- `claims.hpp` is now `rfc3339.hpp`, `claims.hpp`, `validation.hpp`,
  `holder_proof.hpp` and `token.hpp`. `cb2/cb2.hpp` still includes
  everything.
- The C library copies and allocates less; a raw seal or open needs half
  the memory.
- Archives for five computers with a shared and a static library, a CMake
  package and a pkg-config file, made by `bindings/c/scripts/package.sh`.

### Packages

- .NET: the package `Cb2`, new.
- Rust: the crate `cb2-token`, new.
- PHP: the extension `cb2`, new, installed with PIE.
- Java and Kotlin: one jar with the engines for macOS, Linux and Windows.
- Java, Kotlin and Android: the group is `io.github.crdzbird`, which was
  `com.cipherbird` in builds made from the source. The Java packages keep
  their names.
- Android: one native library for each ABI instead of two.
- Python: a wheel for each of five platforms, Windows included, and a
  source distribution that compiles its own engine.
- Go: the engines are in the module. `cb2_pkgconfig` is the build tag to
  link a library of your own.
- Swift: a package to add by the address of this repository.
- Dart: a build hook bundles the engine. Programs are built with
  `dart build cli`, since `dart compile exe` runs no hooks.
- Flutter: the plugin builds nothing; its scripts and the variables
  `CB2_PQ`, `CB2_ANDROID_ABIS`, `CB2_DEPS_ROOT`, `CB2_DEPS_LIBS` and
  `CB2_OPENSSL_CHACHA` are gone.
- JavaScript: ready for npm, with random bytes taken a buffer at a time.
  The WebAssembly is built with Emscripten 7, whose oldest Safari is 15.4.
