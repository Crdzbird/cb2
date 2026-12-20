# cb2_flutter

cb2 is a format for security tokens, the short strings a server hands out
after a login and later accepts as proof of who is calling. It does the
job of JWT and PASETO with more of the checks built in, post-quantum
signatures, and tokens that can be bound to the client they were issued
to. This Flutter plugin re-exports the whole Dart API of package
[`cb2`](https://github.com/Crdzbird/cb2/tree/main/bindings/dart), which brings the native cb2 library for each
platform, so one import is enough. The format is described in the
[root README](https://github.com/Crdzbird/cb2/blob/main/README.md),
[docs/SPEC.md](https://github.com/Crdzbird/cb2/blob/main/docs/SPEC.md) and
[docs/PROTOCOL.md](https://github.com/Crdzbird/cb2/blob/main/docs/PROTOCOL.md).

Status: version 0.5.0. cb2 has not yet
been reviewed by anyone but its author. iOS, macOS, Android and the web
are built and tested; Linux and Windows are built in CI.

## Install

    flutter pub add cb2_flutter

cb2_flutter is on pub.dev from version 0.5.0 on. Nothing needs building or
installing: no NDK, no CocoaPods, no CMake. The engine comes ready inside
package cb2, and Flutter bundles the one for the target with the app.

### From the source

The engines are not in git. Build them in a clone of the repository for
the platforms the app targets, and depend on the path of both packages:

    bash scripts/engine/build_engines.sh iphoneos-arm64 iphonesimulator-arm64

```yaml
dependencies:
  cb2_flutter:
    path: /path/to/cb2/bindings/flutter/cb2_flutter
dependency_overrides:
  cb2:
    path: /path/to/cb2/bindings/dart
```

`phones` names all targets of iOS and Android at once, and `computers`
those of macOS, Linux and Windows; the Apple ones need Xcode, the Android
ones an NDK, the Linux ones Docker, and the Windows one MinGW-w64.

## Quick start

```dart
import 'dart:isolate';

import 'package:cb2_flutter/cb2_flutter.dart';

Future<String> issueAndCheck() => Isolate.run(() {
  Cb2Flutter.ensureInitialized();
  final key = LocalKey.generate();
  final token = Token.seal(key, {
    'iss': 'https://issuer.example',
    'aud': 'api',
    'sub': 'user-1',
    'exp': '2099-01-01T00:00:00+00:00',
  });
  final claims = Token.open(
    key,
    token,
    const Rules(issuer: 'https://issuer.example', audience: 'api'),
  );
  key.dispose();
  return '${claims['sub']}';
});
```

`issueAndCheck()` completes with `user-1`. Call
`Cb2Flutter.ensureInitialized()` once in every isolate before its first
cb2 call; it makes the loader use the engine in the app. Every
cb2 call is synchronous and cb2.public signing takes a fraction of a
millisecond, so run token work off the UI isolate as above.

In a browser there is no second isolate and the library is a
WebAssembly engine that loads asynchronously, so await `Cb2Flutter.load()`
once before the first cb2 call, typically in `main`; until it completes
every call throws a `Cb2Exception` named `unavailable`. `load` works on
every platform (natively it opens the library early), so one `main`
serves all of them:

```dart
Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  await Cb2Flutter.load();
  runApp(const App());
}
```

## Token kinds

| Kind | Use it when |
| --- | --- |
| cb2.local | the service that issues the token also checks it, or shares a key with the one that does; the claims are encrypted |
| cb2.public | others must check tokens without being able to issue them; Ed25519 and ML-DSA-65 both sign every token |
| cb3.local, cb3.public (experimental) | the same as cb2.local and cb2.public with tokens about half the size; the format may still change |
| holder proofs | a stolen token alone must not be enough: the client proves it holds the key the token names |
| key wrapping and sealing | a local key has to be stored, or sent to another party |

## API overview

Everything in package `cb2` is available through
`package:cb2_flutter/cb2_flutter.dart`: `LocalKey`, `SecretKey`,
`PublicKey`, `Token`, `CompactToken`, `ClaimTable`, `Rules`,
`HolderRules`, `Holder`,
`Local`, `Public`, `KeyWrap`, `Seal`, `Cb2Exception` and the rest; see the
[package cb2 README](https://github.com/Crdzbird/cb2/blob/main/bindings/dart/README.md) for each. The plugin adds one
class, `Cb2Flutter`, whose `ensureInitialized()` makes the bundled
engine win over one named by the environment.

## Errors and disposal

Every refusal is a `Cb2Exception` whose `name` is stable, such as
`expired`, `replayed`, `audience_mismatch` or `proof_mismatch`; the full
list is in the package cb2 README. Keys are native handles, freed when
collected or at once by `dispose()`.

## Native library per platform

Each engine is one library with libsodium, BLAKE3 and liboqs inside. It
exports the 75 `cb2_*` functions of `cb2_c.h` and nothing else, needs only
the system, and is built by `scripts/engine` of the repository from
sources pinned by checksum.

| platform | in the app | needs | size |
| --- | --- | --- | --- |
| iOS | `cb2_c.framework` | iOS 15 | 371 KB |
| macOS | `cb2_c.framework`, both architectures | macOS 11 | 806 KB |
| Android | `libcb2_c.so` for arm64-v8a, armeabi-v7a and x86_64, aligned to 16 KB pages | Android 7 (API 24) | 401 KB, 339 KB and 435 KB |
| Linux | `lib/libcb2_c.so` for x86_64 or arm64 | glibc 2.28 | 676 KB or 397 KB |
| Windows | `cb2_c.dll` for x86_64 | | 567 KB |

The example's integration test passes on macOS, on the iOS simulator and
on an Android 7 emulator; an app with this plugin and the
[Android library](https://github.com/Crdzbird/cb2/tree/main/bindings/android) at once has no clash, since their
libraries have different names. When another native plugin of the app
ships fewer Android ABIs, limit the app to the same ones with
`flutter build apk --target-platform android-arm64,android-x64`;
otherwise a phone of the missing ABI installs the app and fails on its
first call there.

### Web: built and tested

The plugin declares a web platform (`Cb2FlutterWeb`, which registers
nothing), and package cb2 runs in a browser over the WebAssembly build
of the C ABI that `bindings/js` ships: the same C++, with cb2.public and
kcb2.seal. Package cb2 declares that engine as assets, so Flutter
serves it with the app at `assets/packages/cb2/js/src/cb2.js` (and the
core at `assets/packages/cb2/js/dist/cb2_core.wasm`) and
`Cb2Flutter.load()` finds it there with no setup. An app served under
another path keeps working through `<base href>`, which the loader
resolves against; to serve the engine elsewhere, set
`Cb2Library.engineUrl` before `load`, or build with
`--dart-define=CB2_WEB_ENGINE=<url of src/cb2.js>`. The engine fails
closed: a missing or wrong module leaves every call refused as
`unavailable`. Serve `.wasm` as `application/wasm` for a streaming
compile. The example app was built with `flutter build web` and its
demo run in Chrome; package cb2's browser suites run under dart2js and
dart2wasm. See [In a browser](https://github.com/Crdzbird/cb2/blob/main/bindings/dart/README.md#in-a-browser) in the
package cb2 README for what differs there.

## Example app

`example/` seals and opens a cb2.local token and a compact cb3.local
token, alone and under a claim table, signs and verifies a cb2.public
token, and shows the library refusing a replayed token, a tampered token
and a token for another audience, off the UI isolate, or on it in a
browser. It runs on iOS, macOS, Android and the web and has an
integration test:

    cd example
    flutter run -d macos
    flutter run -d chrome
    flutter test integration_test/app_test.dart -d macos

`integration_test/benchmark_test.dart` times every token format on a
device with the cases of the Dart benchmark (`bindings/dart/benchmark`),
in profile mode, and writes the table to
`build/integration_response_data.json`:

    flutter drive --profile --driver=test_driver/integration_test.dart \
        --target=integration_test/benchmark_test.dart -d <device>

## Benchmarks

The timings of cb2 against dart_jsonwebtoken and paseto_dart are in the
[package cb2 README](https://github.com/Crdzbird/cb2/blob/main/bindings/dart/README.md#benchmarks). They come from an
AOT-compiled Dart program on an Apple M3 Max and apply to Flutter apps
too, since the plugin runs the same native library. In short, cb2.local
issues and checks a token in about 9 microseconds; cb2.public in about
150 to 190 microseconds, with tokens of about 4.8 KB because every token
carries a post-quantum ML-DSA-65 signature next to Ed25519. The
experimental compact cb3.local token is about 7 microseconds and 209
bytes against 389, and 176 bytes under a claim table of the issuer and
the audience.

On a phone the same benchmark runs through `integration_test/benchmark_test.dart`.
On a Pixel 7 Pro (Tensor G2, Android 17), profile mode, the median of
three runs, in microseconds:

| format | issue | check | bytes |
| --- | ---: | ---: | ---: |
| cb2.local | 32.6 | 46.9 | 389 |
| cb3.local | 30.4 | 31.1 | 209 |
| cb3.local, claim table | 31.2 | 30.1 | 176 |
| JWT HS256 (dart_jsonwebtoken) | 49.6 | 46.9 | 244 |
| PASETO v4.local (paseto_dart) | 283 | 251 | 303 |
| cb2.public | 567 | 356 | 4,802 |
| cb3.public | 561 | 336 | 4,622 |
| JWT EdDSA (dart_jsonwebtoken) | 2,649 | 2,504 | 287 |
| JWT ES256 (dart_jsonwebtoken) | 6,105 | 8,869 | 287 |
| PASETO v4.public (paseto_dart) | 3,278 | 2,290 | 304 |

The phone is three to five times slower than the M3 Max for the local
tokens and two to three times for the public ones. Checking a compact
token costs a third less than a cb2.local one, because there is no JSON
or RFC 3339 text to parse; issuing costs about the same, because most of
it is the call across FFI with the claims as JSON.

## Development

    flutter pub get
    flutter analyze --fatal-infos
    flutter test

Host tests use the engine of this machine, which
`scripts/engine/build_engines.sh` builds. The plugin and the example follow
`very_good_analysis` with strict casts, inference and raw types; every
Dart file holds one class and stays under a hundred lines.
