#!/usr/bin/env bash
#
# Runs the quick start of the README on the finished jar alone, in an empty
# directory, with nothing but a JDK: the engine must come out of the jar.
#
# usage: bash bindings/java/scripts/check_jar.sh [cb2.jar]
#
# Without a jar it takes the one `./gradlew :cb2:jar` made.
#
set -euo pipefail

HERE="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="$(sed -n 's/^version=//p' "$HERE/gradle.properties")"
JAR="${1:-$HERE/cb2/build/libs/cb2-$VERSION.jar}"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK:?}"' EXIT

mkdir "$WORK/tmp"
cp "$JAR" "$WORK/cb2.jar"
sed '/^package /d' "$HERE/examples/token-service/src/main/java/com/cipherbird/cb2/example/service/QuickStart.java" \
  > "$WORK/QuickStart.java"
cd "$WORK"
java -Dcb2.jni.tmpdir=tmp -cp cb2.jar QuickStart.java | tee out
grep -q '^opened again:    refused, replayed' out
grep -q '^verified:         {' out
case "$(uname -s)" in
  MINGW* | MSYS*) ;;
  *) [[ -z "$(ls tmp)" ]] || { echo "the engine was left in the temporary directory" >&2; exit 1; } ;;
esac
