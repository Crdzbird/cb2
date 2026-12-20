# cb2 for Dart

cb2 is a format for security tokens, the short strings a server hands out
after a login and later accepts as proof of who is calling. It does the
job of JWT and PASETO with more of the checks built in, post-quantum
signatures, and tokens that can be bound to the client they were issued
to. This package is the Dart API over the native cb2 library; the format
itself is described in the [root README](https://github.com/Crdzbird/cb2/blob/main/README.md),
[docs/SPEC.md](https://github.com/Crdzbird/cb2/blob/main/docs/SPEC.md) and
[docs/PROTOCOL.md](https://github.com/Crdzbird/cb2/blob/main/docs/PROTOCOL.md).

Status: version 0.5.0. cb2 has not yet
been reviewed by anyone but its author. Flutter apps use
[`cb2_flutter`](https://github.com/Crdzbird/cb2/tree/main/bindings/flutter/cb2_flutter), which re-exports this API and
makes sure an app runs the engine it ships. In a browser the same import runs over the
WebAssembly build of the library; see [In a browser](#in-a-browser).

## Install

    dart pub add cb2

cb2 is on pub.dev from version 0.5.0 on. Nothing else is needed. The
package holds the engine, the native library `libcb2_c` with libsodium,
BLAKE3 and liboqs inside, for macOS 11 or later, Linux with glibc 2.28 or
later (both x86_64 and arm64), Windows (x86_64), iOS 15 or later and
Android 7 or later. Its build hook, `hook/build.dart`, hands Dart or
Flutter the one for the target, so it is there under `dart run`,
`dart test`, `dart build` and in every Flutter app. `dart compile exe`
does not run build hooks; use `dart build cli`, which makes the program
and its library.

### From the source

The engines are not in git. In a clone of the repository, build the one of
your machine (see [the C library](https://github.com/Crdzbird/cb2/blob/main/bindings/c/README.md)) and depend on the path:

    bash scripts/engine/build_engines.sh macosx-arm64

```yaml
dependencies:
  cb2:
    path: /path/to/cb2/bindings/dart
```

Engines kept elsewhere, laid out as that script does, are named in the
`pubspec.yaml` of the app:

```yaml
hooks:
  user_defines:
    cb2:
      engines: path/to/engines
```

## Quick start

```dart
import 'package:cb2/cb2.dart';

void main() {
  final key = LocalKey.generate();
  final token = Token.seal(key, {
    'iss': 'https://issuer.example',
    'aud': 'api',
    'sub': 'user-1',
    'exp': '2099-01-01T00:00:00+00:00',
    'jti': 'id-1',
  });
  print(token);

  final seen = <String>{};
  final rules = Rules(
    issuer: 'https://issuer.example',
    audience: 'api',
    replay: seen.add,
  );
  print(Token.open(key, token, rules)['sub']);

  try {
    Token.open(key, token, rules);
  } on Cb2Exception catch (e) {
    print('refused: ${e.name}');
  }
  key.dispose();
}
```

It prints a token of about 320 characters that starts with
`cb2.local.`, then `user-1`, then `refused: replayed`: the second open
sees the same `jti` again and the replay check refuses it.

## Token kinds

| Kind | Keys | Use it when |
| --- | --- | --- |
| cb2.local | one shared `LocalKey` (XChaCha20 with keyed BLAKE3) | the service that issues the token also checks it, or shares a key with the one that does; the claims are encrypted |
| cb2.public | a `SecretKey` signs, its `PublicKey` verifies (Ed25519 and ML-DSA-65, both required) | others must check tokens without being able to issue them; the claims are readable |
| cb3.local, cb3.public (experimental) | the same keys as cb2.local and cb2.public | the same as cb2.local and cb2.public with tokens about half the size; the format may still change |
| holder proofs | a client key named in the token's `cnf` claim | a stolen token alone must not be enough: the client proves it holds its key on each request |
| `KeyWrap`, `Seal` | a wrapping `LocalKey`, or a `RecipientKey` (X-Wing) | a local key has to be stored, or sent to another party |

## API overview

| Type | What it does |
| --- | --- |
| `LocalKey`, `SecretKey`, `PublicKey` | Keys for cb2.local and cb2.public, from bytes, PASERK text, or fresh randomness; `keyId` names the key in token footers. |
| `RecipientKey`, `RecipientPublicKey` | X-Wing pairs for kcb2.seal. |
| `Token` | Claims tokens as `Map<String, Object?>`: `seal`, `open`, `sign`, `verify`, and `peekKeyId` to pick a key before checking. |
| `CompactToken` | The same claims, rules and verdicts as `Token` as the experimental compact cb3.local and cb3.public tokens: `seal`, `open`, `sign`, `verify`, and `peekKeyDigest` with `keyDigest` to pick a key before checking. Each takes an optional `table:`. |
| `ClaimTable` | An ordered list of strings, typically the issuer and its audiences, that an issuer and its verifiers both configure; under it a compact token carries an iss or aud in the list as an index, and opens only under the same table. `fromEntries`, `digest` to compare tables, `dispose`. |
| `Rules` | What a claims token is checked against: issuer, audience, subject, clock and skew, lifetime, replay, `cnf`. |
| `HolderRules`, `ProofRequest` | The holder proof presented with a token and the request it must match. |
| `Holder` | Makes holder proofs, public and local mode, and normalizes request targets. |
| `Local`, `Public` | Raw tokens over bytes, with an optional footer and implicit assertion. |
| `KeyWrap`, `Seal` | Wrap a local key under another, or seal it to a recipient. |
| `hasPublic()`, `hasSeal()`, `version()` | What the loaded native library was built with. |

Registered times (`exp`, `nbf`, `iat`) are RFC 3339 text. Every call is
synchronous. cb2.public signing takes a fraction of a millisecond, so an
app with a UI should run it off the main isolate with `Isolate.run`.

## Errors and disposal

Every refusal and failure is a `Cb2Exception` with the numeric `code`
and a stable `name`: `invalid`, `too_large`, `argument`,
`rules_incomplete`, `internal`, `unavailable`, `claims_malformed`,
`missing_exp`, `expired`, `not_yet_valid`, `issued_in_future`,
`lifetime_exceeded`, `issuer_mismatch`, `audience_mismatch`,
`subject_mismatch`, `missing_jti`, `replayed`, `missing_cnf`,
`missing_proof`, `proof_invalid`, `proof_malformed`, `proof_expired`,
`proof_mismatch` and `proof_replayed`. Match on `name`.

Keys are native handles. A `NativeFinalizer` frees them when the Dart
object is collected; call `dispose()` to free one at once. A disposed
key throws `StateError` when used. A replay check is a plain Dart
callback, `bool Function(String jti)`, run during the call; one that
throws refuses the id.

## Locating the native library

`Cb2Library.open` tries, in order:

1. the path in the environment variable `CB2_C_LIBRARY`;
2. the engine the build hook bundled;
3. the platform spelling of `Cb2Library.name` (`cb2_c` by default),
   resolved by the dynamic linker: `cb2_c.framework/cb2_c` then
   `libcb2_c.dylib` on iOS and macOS, `cb2_c.dll` on Windows,
   `libcb2_c.so` elsewhere;
4. the symbols of the running process, for a statically linked build.

With `Cb2Library.preferBundled` set, `CB2_C_LIBRARY` is only tried after
the second and the third. `cb2_flutter` sets it, so an app always uses
the engine it ships and its environment cannot swap it. With another
`Cb2Library.name` the second step is left out. The library is opened on
the first call into cb2 and kept for the life of the isolate, so set
`Cb2Library.name` and `Cb2Library.preferBundled` before that call if
needed. On a platform cb2 has no engine for, such as Alpine, steps 1, 3
and 4 remain.

## In a browser

`package:cb2/cb2.dart` is a conditional export. Outside a browser it is
the dart:ffi API above; compiled with dart2js or dart2wasm it is the same
API over the WebAssembly build of the C ABI that the
[JavaScript binding](https://github.com/Crdzbird/cb2/tree/main/bindings/js) ships, so every call runs the same C++ and
gives the same tokens and verdicts. The browser suites run every check
of the native suite unchanged, the holder proof vectors of
`tests/vectors/proofs.json`, and proofs that cross between the browser
and the native library in both directions.

The engine lives in this package under `js/`: `js/src/*.js` is the
binding and `js/dist/cb2_core.js` with `cb2_core.wasm` its core, byte
for byte the files of `bindings/js` (`tool/sync_web_engine.sh` copies
them, and `--check` fails CI when they drift). A browser cannot load
WebAssembly synchronously, so load it once before the first call:

```dart
import 'package:cb2/cb2.dart';

Future<void> main() async {
  await Cb2Library.load();
  final proofKey = LocalKey.fromPaserk(proofKeyText);
  final proof = Holder.proveLocal(
    proofKey,
    htm: 'POST',
    htu: Holder.normalizeTarget('https://api.example/ojo.v1.Auth/Refresh'),
    accessToken: accessToken,
    jti: jti,
    now: DateTime.now().millisecondsSinceEpoch ~/ 1000,
  );
  proofKey.dispose();
}
```

`Cb2Library.load` imports the module at `Cb2Library.engineUrl`, resolved
against the document's base URI. It defaults to
`assets/packages/cb2/js/src/cb2.js`, where Flutter serves the assets
this package declares, so a Flutter web app needs nothing more. Another
app serves `js/` itself and points the loader at it, before the load or
at build time:

```dart
Cb2Library.engineUrl = 'cb2/js/src/cb2.js';
```

    dart compile js -DCB2_WEB_ENGINE=cb2/js/src/cb2.js ...

The engine fails closed. Until `load` completes, every call throws a
`Cb2Exception` named `unavailable` (code 6, `Cb2Exception.unavailable`),
and so does a module that is not the binding. A module or core that
cannot be fetched or instantiated rejects `load` with the browser's
error, nothing is loaded, and the next `load` tries again;
`Cb2Library.isLoaded` says whether calls are served. Serve
`cb2_core.wasm` as `application/wasm` so the browser compiles it while
it streams; with another type the core still loads, from a full
download.

What differs in a browser:

- Keys and claim tables are objects of the JavaScript binding in the
  engine's heap: `handle` is a `JSObject`, and `adopt` takes one. A
  `Finalizer` frees them when collected; `dispose` frees one at once.
- `Cb2Library.name`, `preferBundled` and `candidates()` exist so code
  that names the native library compiles, but there is no native
  library; `candidates()` lists the engine URL. Outside a browser,
  `engineUrl` and `bundledEngine` exist for the same reason, and `load`
  opens the native library early so a missing one fails there.
- Claims cross the JavaScript binding as JSON, so an integer claim is
  exact up to 2^53; registered times are text, and Unix seconds stay
  well inside that.
- The build carries cb2.public and kcb2.seal: `hasPublic()` and
  `hasSeal()` are true.

Nothing else is native only: every type and call of the API overview
works in a browser.

## Example

`example/cb2_example.dart` issues, opens and verifies a cb2.local and a
cb2.public token, opens a compact cb3.local token alone and under a
claim table, and shows three refusals:

    dart run example/cb2_example.dart

```
cb2 0.5.0, public true, seal true
cb2.local token: cb2.local.OIsZ972iGacKSe...(347 chars)
opened: sub user-1, role reader
the same token again: refused with replayed
cb3.local token: cb3.local.uSEf1Ahb9aR6Ec...(205 chars)
opened compact: sub user-1, jti local-2
under a claim table: cb3.local.mI82SZ_TTubq1H...(172 chars)
opened tabled: iss https://issuer.example, aud api
a tampered token: refused with invalid
cb2.public token: cb2.public.eyJpc3MiOiJod...(4762 chars)
verified: sub user-1, role reader
a token for another audience: refused with audience_mismatch
```

The Flutter example app in `bindings/flutter/cb2_flutter/example` runs
the same demo on iOS, macOS, Android and the web.

## Benchmarks

`benchmark/` is a separate package, so this one gains no JWT or PASETO
dependency. It times issuing a token, and checking it with its claims
validated (issuer, audience, expiry), on the same claims for every
format: `iss`, `sub`, `aud`, `exp`, `iat`, `jti` and one short custom
claim. cb2 and PASETO carry the times as RFC 3339 text, JWT as seconds.
The competitors are
[dart_jsonwebtoken](https://pub.dev/packages/dart_jsonwebtoken) 3.4.1,
by far the most used JWT package on pub.dev, and
[paseto_dart](https://pub.dev/packages/paseto_dart) 2.1.0, the
maintained PASETO v4 package (the older `paseto` package was last
released in 2023 and needs the Flutter SDK). paseto_dart checks only the
cryptography, so the benchmark adds the same issuer, audience and time
checks after it.

Apple M3 Max, macOS 27.2.1, Dart 3.14.2, compiled with `dart build cli`,
2026-12-16. Each cell is the median of three runs; each run takes the
median of 21 samples of 25 ms after 300 ms of warmup. Times are
microseconds per token. Runs differed by up to about 7 percent, with
other work running on the machine (load average about 29 on 14 cores).

| Format | Library | Issue (us) | Check (us) | Bytes |
| --- | --- | ---: | ---: | ---: |
| cb2.local | cb2 0.5.0 (native, FFI) | 6.0 | 6.6 | 389 |
| cb3.local | cb2 0.5.0 (native, FFI) | 5.6 | 4.8 | 209 |
| cb3.local, claim table | cb2 0.5.0 (native, FFI) | 5.5 | 4.6 | 176 |
| JWT HS256 | dart_jsonwebtoken 3.4.1 (pure Dart) | 23.0 | 21.6 | 244 |
| PASETO v4.local | paseto_dart 2.1.0 (pure Dart) | 92.7 | 82.2 | 303 |
| cb2.public | cb2 0.5.0 (native, FFI) | 109 | 101 | 4802 |
| cb3.public | cb2 0.5.0 (native, FFI) | 108 | 97.9 | 4622 |
| JWT EdDSA | dart_jsonwebtoken 3.4.1 (pure Dart) | 1730 | 1715 | 287 |
| JWT ES256 | dart_jsonwebtoken 3.4.1 (pure Dart) | 3725 | 5487 | 287 |
| PASETO v4.public | paseto_dart 2.1.0 (pure Dart) | 2470 | 1687 | 304 |

Read it with two facts in mind. First, these are different kinds of
implementation: cb2 runs native C++ through FFI, while both competitors
are pure Dart, so the gap mostly measures native against Dart
cryptography, not the formats. Second, cb2.public carries a post-quantum
ML-DSA-65 signature next to Ed25519, so as a format it is slower and much
larger than the classical-only ones: about 4.8 KB against about 300
bytes. It comes out faster here only because the Dart Ed25519 and P-256
code is slow. Against native Ed25519 (PASETO v4.public in the C++
benchmark under "Benchmark in detail" in the root README), cb2.public is
about ten times slower to sign and about twice as slow to verify.
cb2.local tokens are larger than PASETO v4.local ones mainly because
they carry the key id in the footer.
The compact cb3.local token carries the same claims as CBOR and a
16-byte digest of the key id instead of its text, which brings it to 209
bytes, below PASETO v4.local, and makes it slightly quicker to issue and
check. cb3.public saves the same 180 bytes, which matters little next to
the signatures. Under a claim table of the issuer and the audience, both
travel as one-byte indexes and cb3.local comes to 176 bytes for the
same time.

Run it yourself:

    cd benchmark
    dart pub get
    dart build cli --target bin/cb2_benchmark.dart -o out
    out/bundle/bin/cb2_benchmark

## Development

    dart pub get
    dart format --set-exit-if-changed .
    dart analyze --fatal-infos
    dart test
    dart test -p chrome
    dart test -p chrome -c dart2wasm
    bash tool/sync_web_engine.sh --check

They use the engine in `engines/` at the root of the repository, or the
library `CB2_C_LIBRARY` names. Before publishing,
`tool/bundle_engines.sh` copies the engines of all platforms into the
package, and `tool/check_package.sh` runs the example on the result,
outside the repository.

The browser suites under `test/web` need Chrome: the cross checks spawn a VM isolate (`spawnHybridUri`) that answers the
browser with the native library. After `bindings/js/build.sh` or a
change under `bindings/js/src`, run `tool/sync_web_engine.sh` to refresh
the copy under `js/`.

The package follows `very_good_analysis` with strict casts, inference
and raw types. Every Dart file holds one class and stays under a hundred
lines. The FFI signatures and lookups sit under `lib/src/ffi` and are not
exported; `KeyCalls` serves all five key kinds, since their entry points
share one naming scheme. Keys are created by static methods
(`LocalKey.generate`, `LocalKey.fromPaserk`, ...) rather than
constructors, since a key is a native handle and cannot be a const
value. The browser implementation sits under `lib/src/web`, one class
per file like the native one, and `lib/cb2.dart` picks one of the two
barrels, `lib/src/cb2_native.dart` or `lib/src/cb2_web.dart`. CI runs all of the above, the example, and a short smoke run of
the benchmark.
