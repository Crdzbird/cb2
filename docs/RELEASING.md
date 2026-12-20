# Releasing cb2

How to make a release of every package. Nothing here happens by itself: a
person starts each step that publishes. No password, token or key is in
this repository.

A version that is published cannot be replaced on npm, PyPI, NuGet, Maven
Central, pub.dev or crates.io, and Go's proxy keeps a tag for ever. Make a new version
instead of moving a tag. No version is out yet, so the first release starts
with [the setup](#setup-before-the-first-release) at the end.

## The packages

| package | registry and name | published by |
|---|---|---|
| JavaScript | npm `cb2` | workflow "Release npm" |
| Python | PyPI `cb2`, five wheels and a source distribution | workflow "Release PyPI" |
| C# | NuGet `Cb2` | workflow "Release NuGet" |
| Java, Kotlin, Android | Maven Central `io.github.crdzbird`: `cb2`, `cb2-kotlin`, `cb2-android` | `scripts/release/maven_central.sh` |
| Dart, Flutter | pub.dev `cb2`, `cb2_flutter` | `dart pub publish`, `flutter pub publish` |
| Go | the tag `bindings/go/v<version>` | the tag |
| Rust | crates.io `cb2-token` | `cargo publish` |
| PHP | Packagist `crdzbird/cb2`, for PIE | the tag `v<version>` and a file of the GitHub release |
| Swift | the tag `v<version>` and a file of the GitHub release | the release |
| C | archives of the GitHub release | the release |
| C++ | the tag `v<version>` | the tag |

The packages of `cb2-oauth` in [oauth/](../oauth) belong to a release too,
and go out [after the packages they build on](#5-publish-cb2-oauth).

## 1. Prepare the version

1. Write the version into `VERSION` and run `python3 scripts/version.py`.
2. In `CHANGELOG.md`, write the date of the release beside the version. Read
   it and the changelogs it names once as a user would.
3. Build every engine, on a Mac with Docker, MinGW-w64, an Android NDK and
   a JDK:

   ```bash
   bash scripts/engine/build_engines.sh computers phones
   ```

   ```bash
   bash scripts/engine/build_engines.sh --jni computers
   ```

4. Put them into the Go module, which holds them in git:

   ```bash
   bash bindings/go/scripts/sync_engines.sh
   ```

5. Build the archive for Swift:

   ```bash
   bash bindings/swift/scripts/prepare-release.sh
   ```

   It writes the checksum into `Package.swift`. Keep
   `bindings/swift/dist/Cb2C.xcframework.zip`: the release needs this very
   file. Building it again gives the same one only with the same Xcode.
6. Commit, open a pull request and merge it when its checks are green.

## 2. Check

On the commit to be released:

```bash
python3 scripts/version.py --check
```

```bash
python3 scripts/notices.py --check
```

```bash
bash bindings/go/scripts/sync_engines.sh --check
```

```bash
bash bindings/dart/tool/sync_web_engine.sh --check
```

```bash
bash bindings/swift/scripts/prepare-release.sh --check
```

The last one compares the archive for Swift that is kept on this machine
with the checksum in `Package.swift`. CI cannot: it builds an archive of its
own.

Wait until CI and Packages are green for this commit on `main`. Packages
has then used every finished package on clean machines. The workflows of
step 4 publish the files of that run, and GitHub keeps them for 90 days.

## 3. Tag and create the GitHub release

Three tags on the same commit: `v<version>`, and `bindings/go/v<version>` and
`oauth/go/v<version>`, which are the ones Go looks for. Attach to the release of `v<version>`:

- `Cb2C.xcframework.zip` from step 1. Until it is there, the Swift package
  does not resolve;
- the C archives, from the artifacts `package-c-*` of the Packages run;
- `php_cb2-v<version>-src.tgz`, from the artifact `packages` of that run. PIE
  looks for exactly this name, and cannot install the extension without it.

On the commit to be released, with the archive for Swift in place, this
collects the other files into `release/`:

```bash
gh run download "$(gh run list --workflow packages.yml --branch main --commit "$(git rev-parse HEAD)" --status success --limit 1 --json databaseId --jq '.[0].databaseId')" --pattern 'package-c-*' --name packages --dir release
```

These make the tags, push them and write the release as a draft, which
only you see:

```bash
for tag in "v$(cat VERSION)" "bindings/go/v$(cat VERSION)" "oauth/go/v$(cat VERSION)"; do git tag -a "$tag" -m "cb2 $(cat VERSION)"; git push origin "refs/tags/$tag"; done
```

```bash
gh release create "v$(cat VERSION)" --verify-tag --draft --title "cb2 $(cat VERSION)" --notes "See CHANGELOG.md." bindings/swift/dist/Cb2C.xcframework.zip release/package-c-*/cb2_c-* release/packages/php_cb2-*-src.tgz
```

Read the draft on GitHub, put the part of `CHANGELOG.md` for this version
into it, and publish it at once: the Swift and the PHP package need its files.

## 4. Publish

**npm.** On the Actions page run "Release npm" on `main`, first without the
box ticked, which is a dry run, then with it.

**PyPI and NuGet.** Run "Release PyPI" and "Release NuGet" with the tag, first
without the box ticked. They then show the files and their checksums.

**Maven Central.** From a clean checkout of the tag, with the engines built:

```bash
(cd bindings/java && ./gradlew publishAllPublicationsToLocalRepository)
```

```bash
bash bindings/android/scripts/build-aar.sh
```

Remove `build/maven` of both first when an older version is in them.

```bash
bash scripts/release/maven_central.sh bindings/java/build/maven bindings/android/build/maven
```

The last one signs every file, checks that everything Maven Central asks for
is there and uploads it. With `CB2_SIGN_ONLY=1` it uploads nothing. Nothing is
public until you press Publish at
https://central.sonatype.com/publishing/deployments.

**pub.dev.** The engines go into the package first. `cb2` has to be out
before `cb2_flutter`, which depends on it:

```bash
bash bindings/dart/tool/bundle_engines.sh
```

```bash
(cd bindings/dart && dart pub publish)
```

```bash
(cd bindings/flutter/cb2_flutter && flutter pub publish)
```

Both show the list of files and ask before they upload. Look for the
eleven engines in the first one. For the second, pub remarks that
`pubspec_overrides.yaml` replaces a dependency; that file is for this
repository only.

**crates.io.** The engines go into the crate first, and the second line uses
the packed crate from an empty project:

```bash
bash bindings/rust/scripts/bundle_engines.sh
```

```bash
bash bindings/rust/scripts/check_crate.sh
```

```bash
(cd bindings/rust && cargo publish --allow-dirty)
```

`--allow-dirty` is for the engines, which git ignores.

**Packagist** reads the tag by itself once the repository is registered there.

## 5. Publish cb2-oauth

Each needs the cb2 package of its language to be on the registry already:
they name its version. No workflow does this yet, so it is by hand.

```bash
(cd oauth/js && npm publish --access public --provenance=false)
```

```bash
(cd oauth/python && python -m build && python -m twine upload dist/*)
```

```bash
dotnet pack oauth/dotnet/src/Cb2.OAuth -c Release -o packages && dotnet nuget push packages/Cb2.OAuth.*.nupkg --source https://api.nuget.org/v3/index.json --api-key "$NUGET_KEY"
```

```bash
(cd oauth/rust && cargo publish)
```

- **Maven Central:** nothing to do. `cb2-oauth` is part of the Java build of
  step 4 and goes out with it.
- **Go:** the tag `oauth/go/v<version>` is all. Its `go.mod` names
  `bindings/go` with the same version, so that tag has to be out first.
- **PHP:** Packagist takes one package from a repository, and this one gives
  the extension. `cb2-oauth` therefore needs a repository of its own,
  `Crdzbird/cb2-oauth-php`, which holds nothing but `oauth/php`:

  ```bash
  git push git@github.com:Crdzbird/cb2-oauth-php.git "$(git subtree split --prefix oauth/php)":refs/heads/main
  ```

  Then tag that commit `v<version>` there.

## 6. Try it as a user

In an empty project for each language, install the package from its
registry and run the quick start of its README. For Swift and Go this also
shows that the tag and the file of the release are right:

```bash
go get github.com/Crdzbird/cb2/bindings/go@latest
```

Then set `RELEASED` to true in `site/pages.mjs` and merge that. Until then the
site says that the packages are not on the registries yet, so this comes
last. Open https://crdzbird.github.io/cb2/ and check that it names the
version.

## Setup before the first release

Each of these is done once, with the account of the owner. On 2026-12-20 the
names `cb2` (npm, PyPI, pub.dev), `cb2_flutter` (pub.dev) and `Cb2` (NuGet)
were free.

- **GitHub:** in the settings of the repository, under Security, turn on
  private vulnerability reporting, which [SECURITY.md](../SECURITY.md) sends
  people to.
- **npm:** a package has to exist before npm trusts a workflow for it (check
  its documentation, as this may have changed). Publish the first version by
  hand: `npm login`, then in `bindings/js`
  `npm publish --access public --provenance=false`. Then, in the settings of
  the package, add `Crdzbird/cb2` and `release-npm.yml` as its trusted
  publisher.
- **PyPI:** at https://pypi.org/manage/account/publishing/ add a pending
  publisher: project `cb2`, owner `Crdzbird`, repository `cb2`, workflow
  `release-pypi.yml`, no environment. The first run creates the project.
- **NuGet:** on nuget.org add a trusted publishing policy: owner `Crdzbird`,
  repository `cb2`, workflow `release-nuget.yml`, no environment. Then set
  the repository variable `NUGET_USER` to the profile name on nuget.org.
- **Maven Central:** `io.github.crdzbird` is the namespace CipherBird already
  uses. The script takes the Portal token from the same two entries of the
  macOS Keychain, and signs with gpg's default key, whose public half has to
  be on a key server.
- **pub.dev:** `dart pub login`.
- **crates.io:** `cargo login`, with a token made for the two crates. The name
  `cb2` there is another project, so the crate is `cb2-token`.
- **Packagist:** sign in with GitHub and submit
  `https://github.com/Crdzbird/cb2`. It reads `composer.json` at the root. For
  `cb2-oauth`, create the second repository named above and submit it too.
