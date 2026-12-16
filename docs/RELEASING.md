# Releasing cb2

How to make a release. Nothing here happens by itself: a person does each
step that publishes, and no registry account or token is in this
repository. No version has been released yet, so the first release also
needs the one-time setup at the end.

A version that is published cannot be replaced on npm, PyPI, NuGet, Maven
Central or pub.dev, and Go's proxy keeps a tag for ever. Make a new version
instead of moving a tag.

## 1. Prepare the version

1. Write the version into `VERSION` and run `python3 scripts/version.py`.
2. In `CHANGELOG.md` and the changelogs it names, replace "not released
   yet" with the date and read them once as a user would.
3. Build every engine, on a Mac with Docker, MinGW-w64, an Android NDK and
   a JDK:

   ```bash
   bash scripts/engine/build_engines.sh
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
   file, since building it again can give another checksum.
6. Commit, open a pull request and merge it when both workflows, CI and
   Packages, are green.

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

The run of the Packages workflow for this commit on `main` has installed
every package on clean machines. Its artifacts are the packages to
publish: `packages` (the jars, the NuGet package, the wheels and the
source distribution), `package-c-*` (the C archives) and
`package-android`. The artifact `package-swift` is not for a release; use
the file of step 1.5.

## 3. Tag and create the GitHub release

Two tags on the same commit, `v<version>` and the one Go looks for,
`bindings/go/v<version>`. Attach to the release of `v<version>`:

- `Cb2C.xcframework.zip` from step 1.5, before telling anybody about the
  release: until it is there, the Swift package does not resolve;
- the C archives.

Then check both from an empty project: add the Swift package by the
address of the repository, and
`go get github.com/Crdzbird/cb2/bindings/go@v<version>`.

## 4. Publish

| registry | what | how |
|---|---|---|
| npm | `bindings/js` | the workflow "Release npm", first without the box ticked, which is a dry run, then with it |
| PyPI | the wheels and the source distribution | `twine upload` |
| NuGet | `Cb2.<version>.nupkg` | `dotnet nuget push` |
| pub.dev | `bindings/dart`, then `bindings/flutter/cb2_flutter` | `bindings/dart/tool/bundle_engines.sh`, then `dart pub publish`, with the changes below |
| Maven Central | `cb2`, `cb2-kotlin`, `cb2-android` | not possible yet, see below |

The Dart packages say `publish_to: none`, and the plugin depends on
package `cb2` by its path. Publishing needs the first line removed from
both and, in the plugin, `cb2: ^<version>` in place of the path.

After each one, install the package from its registry in an empty project
and run its quick start.

## Setup before the first release

- Check that the name is free on each registry: `cb2` on npm, PyPI and
  pub.dev, `Cb2` on NuGet.
- npm: a package has to exist before npm trusts a workflow for it (check its
  documentation, as this may have changed). Publish
  the first version by hand, then name this repository and
  `release-npm.yml` as the trusted publisher of the package.
- Maven Central wants proof of owning `cipherbird.com` for the group
  `com.cipherbird`, or another group, and signed artifacts with sources
  and documentation. The builds publish to a local repository only and do
  not sign.
