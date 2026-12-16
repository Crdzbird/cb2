# cb2_flutter example

One page that runs the cb2 token demo in the native library, off the UI
isolate, or in a browser in its WebAssembly build, and lists every step:

- seal a cb2.local token and open it;
- open it again, refused as `replayed`;
- open a tampered copy, refused as `invalid`;
- seal the same claims as a compact cb3.local token and open it;
- open a compact token made under a claim table, with the same table;
- sign a cb2.public token and verify it with the public key;
- verify it for another audience, refused as `audience_mismatch`.

## Run

Build the engines for where it will run, from the root of the repository,
then run the app:

    bash scripts/engine/build_engines.sh macosx-arm64 phones
    flutter run -d macos
    flutter run -d "iPhone 18 Pro"
    flutter run -d chrome
    flutter build web

The web build needs no native library: package cb2 ships its
WebAssembly engine as assets, and `main` awaits `Cb2Flutter.load()`
before the app starts.

## Test

    flutter test integration_test -d macos
    flutter test

The integration test drives the app on a device. The host tests check the
step tile, and run the whole demo on the engine of this machine.

## Layout

- `lib/src/demo`: the demo in plain Dart, without Flutter imports; each
  step reports what the library returned or why it refused.
- `lib/src/view`: the page, its state, and one widget per tile.
- `lib/src/app`: the `MaterialApp`.
