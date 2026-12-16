#!/usr/bin/env bash
# Uses the package as pub delivers it, from a program of its own outside
# the repository: runs the example with dart run, then builds it and runs
# the result from another directory. The Dart SDK is all it needs.
# Run tool/bundle_engines.sh first.
#
# usage: check_package.sh
set -euo pipefail
PACKAGE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK:?}"' EXIT
unset CB2_C_LIBRARY
mkdir -p "$WORK/cb2" "$WORK/app/bin"
(cd "$PACKAGE" && cp -R engines hook js lib pubspec.yaml LICENSE THIRD_PARTY_NOTICES.txt "$WORK/cb2/")
cp "$PACKAGE/example/cb2_example.dart" "$WORK/app/bin/tour.dart"
cat > "$WORK/app/pubspec.yaml" << 'EOF'
name: app
publish_to: none
environment:
  sdk: ^3.13.0
dependencies:
  cb2:
    path: ../cb2
EOF
cd "$WORK/app"
dart pub get > /dev/null
dart run bin/tour.dart > "$WORK/run.txt"
dart build cli --target bin/tour.dart -o "$WORK/out" > /dev/null
cd "$WORK"
program=(out/bundle/bin/tour*)
"${program[0]}" | tee built.txt
for said in run.txt built.txt; do
    grep -q '^verified: sub user-1' "$said"
    [[ "$(grep -c ': refused with ' "$said")" == 3 ]]
done
