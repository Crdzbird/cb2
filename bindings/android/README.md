# cb2 for Android and Wear OS

An Android library (AAR) for apps written in plain Kotlin or Java, Wear OS
apps included: the Java API of [bindings/java](../java/README.md) and its
Kotlin extensions, over two native libraries per ABI. It makes and checks
cb2 tokens and holder proofs on the device, for example the
`cb2.holder-local.` proof a client sends with every request to a server
that issued it a bound access token. Flutter apps use
[cb2_flutter](../flutter/cb2_flutter) instead.

| | |
|---|---|
| artifact | `com.cipherbird:cb2-android:0.1.0` |
| minimum SDK | 26 (Android 8.0) |
| ABIs | arm64-v8a, armeabi-v7a, x86_64 |
| native libraries | `libcb2_c.so` (the C ABI, with libsodium, BLAKE3 and liboqs linked in) and `libcb2_jni.so` (the JNI glue) |
| Java packages | `com.cipherbird.cb2`, `com.cipherbird.cb2.kotlin` |
| runtime dependency | kotlin-stdlib |

Both native libraries link libc++ statically, export only their own
functions (`libcb2_c.so` the `cb2_*` functions of `cb2_c.h`,
`libcb2_jni.so` `JNI_OnLoad`, `JNI_OnUnload` and the native methods of
`com.cipherbird.cb2.Native`), and align their LOAD segments to 16 KB, as
Google Play requires for apps targeting Android 15 and later.
cb2.local, cb2.public (ML-DSA-65 with Ed25519), kcb2.seal, the local and
public holder modes and the compact cb3 forms are all in; every message
stays on libsodium's ChaCha20 (no OpenSSL is linked).

## Building

```sh
bindings/android/scripts/build-aar.sh
```

The script needs an Android SDK with NDK 30.0.16248370 and CMake 3.22.1
(it reads `ANDROID_HOME`, and on macOS defaults to
`~/Library/Android/sdk`), JDK 17 or later, and cmake, ninja and make on
the path. It

1. builds libsodium 1.0.22, BLAKE3 1.5.4 and liboqs 0.15.0 (ML-DSA-65 and
   ML-KEM-768, no OpenSSL) for each ABI from the hash-pinned tarballs, with
   the same script as cb2_flutter,
   `bindings/flutter/cb2_flutter/tool/build_android_deps.sh`, into
   `build/android-deps` of this module (cached: a second run skips them);
2. builds the AAR with Gradle: `libcb2_c.so` from the same
   `CMakeLists.txt` as cb2_flutter's Android library, `libcb2_jni.so` from
   `bindings/java/cb2/src/main/cpp/cb2_jni.cpp`, and the Java and Kotlin
   sources of `bindings/java`;
3. publishes it to the Maven repository `build/maven` of this module;
4. checks every packaged library: the exports above, no
   `libc++_shared.so`, and 16 KB LOAD alignment.

It prints one line per library and the paths:

```
arm64-v8a/libcb2_c.so: 74 exports, needs libm.so libdl.so libc.so, LOAD aligned to 0x4000, 466768 bytes
arm64-v8a/libcb2_jni.so: 69 exports, needs libcb2_c.so libm.so libdl.so libc.so, LOAD aligned to 0x4000, 91704 bytes
...
Maven repository: .../bindings/android/build/maven (com.cipherbird:cb2-android:0.1.0)
```

The AAR alone is `build/outputs/aar/cb2-android-release.aar`. Everything
under `build/` is ignored by git.

## Adding the dependency

Point Gradle at the module's Maven repository and add the artifact. In
`settings.gradle.kts`:

```kotlin
dependencyResolutionManagement {
    repositories {
        maven { url = uri("/path/to/cb2/bindings/android/build/maven") }
        google()
        mavenCentral()
    }
}
```

and in the app module:

```kotlin
dependencies {
    implementation("com.cipherbird:cb2-android:0.1.0")
}
```

Or copy the AAR into the app and use
`implementation(files("libs/cb2-android-release.aar"))` together with
`implementation("org.jetbrains.kotlin:kotlin-stdlib")`.

The AAR carries its R8 keep rules (`consumer-rules.pro`): the JNI glue
finds `com.cipherbird.cb2.Native`, `Cb2Exception` and `ReplayCheck` by
name, so a minified app needs nothing extra.

## A holder proof from a Wear OS app

The server issues a cb2.local access token whose `cnf` is a `kcb2.local`
proof key and hands the key to the client with the token. The client
proves every request with it:

```kotlin
import com.cipherbird.cb2.Holder
import com.cipherbird.cb2.LocalKey
import java.util.UUID

fun proofFor(method: String, url: String, accessToken: String, proofKeyPaserk: String, nonce: String?): String =
    LocalKey.fromPaserk(proofKeyPaserk).use { key ->
        Holder.proveLocal(
            key,
            method,
            url,
            nonce,
            accessToken,
            UUID.randomUUID().toString(),
            System.currentTimeMillis() / 1000,
            60,
        )
    }
```

The proof travels with the access token in whatever request header the
server reads it from.

`proveLocal` takes the method, the request target (normalized the way the
verifier normalizes it, see `Holder.normalizeTarget`), the server's nonce
or null, the access token, a fresh proof id, the time in Unix seconds and
the proof lifetime in seconds. Calls are blocking and may come from any
thread.
Everything else, from `Token.open` to `Rules`, the Kotlin rules DSL and
`claims(...)`, is the API described in the
[Java and Kotlin README](../java/README.md).

## Next to CipherBird's AAR

cb2 does not link CipherBird. An app can depend on this AAR and on
CipherBird's `io.github.crdzbird:cipherbird-android` at once: the native
libraries have different names (`libcb2_c.so` and `libcb2_jni.so`
against `libcipherbird_c.so` and `libcipherbird_jni.so`), the classes
live in different packages (`com.cipherbird.cb2` against `cipherbird`),
and each library keeps its own statically linked libsodium, BLAKE3 and
liboqs hidden behind its export list, so neither binds to the other's
copy. Checked with an R8-minified Wear OS app depending on both from
their local Maven repositories: four libraries per ABI in the APK, a
cb2 holder proof opened and its replay refused, and CipherBird's SHA-256
and BLAKE3 of "abc" equal to the published values.

Do not combine this AAR with the cb2_flutter plugin in one APK: both
ship a library named `libcb2_c.so`.

## Differences from the JVM library

- No jar-bundled natives: `Cb2.load()` finds no bundled build for
  Android and falls back to `System.loadLibrary("cb2_jni")`, which loads
  `libcb2_jni.so` and its dependency `libcb2_c.so` from the APK.
  `NativeLoader.source()` reports `library-path`.
- Keys that are never closed are freed by a phantom reference cleaner
  thread (`cb2-cleaner`), because `java.lang.ref.Cleaner` exists on
  Android only from API 33. Closing keys with `use { }` or
  try-with-resources remains the contract.
- No JPMS module: Android does not use `module-info`.

## Tests

The instrumented tests run on a device or emulator:

```sh
cd bindings/android
ANDROID_SERIAL=emulator-5554 ./gradlew connectedDebugAndroidTest
```

Set `ANDROID_SERIAL` so the run stays on the emulator you mean even when
a phone or watch is plugged in.

- `BindingSuiteTest` runs every test method of the JVM library's own
  suites, `bindings/java/cb2/src/test/java` (35) and
  `bindings/java/cb2-kotlin/src/test/kotlin` (22), on the device. They are
  JUnit 5 tests; the class finds their `@Test` methods by reflection and
  runs each one as a JUnit 4 case, so they appear one by one in the
  report.
- `ProofVectorsTest` decides the 53 holder proof vectors of
  `tests/vectors/proofs.json` (local and public proofs, with the verdict
  the C++ reference recorded) and checks every request target
  normalization recorded there.

`./gradlew lintRelease` checks the library, the shared Java and Kotlin
sources included, against API 26 with warnings as errors.

On 2026-11-28 all 59 passed on the `cipherbird-wear-34` emulator (Wear OS
5, API 34, arm64-v8a), on a Pixel 11 Pro XL (API 37, arm64-v8a) and on a
Pixel Watch 2 (Wear OS, API 35), whose userspace is 32-bit and so runs
the armeabi-v7a libraries. x86_64 was built, linked and checked by the
script but not executed: Apple silicon emulators run only arm64-v8a.
