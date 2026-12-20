#!/usr/bin/env bash
# Runs the tests with an extension that is built already.
#
# usage: run.sh <cb2.so> (default modules/cb2.so beside this folder)
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PHP=(php -d "extension=${1:-$HERE/../modules/cb2.so}" -d display_errors=stderr -d error_reporting=-1)
"${PHP[@]}" "$HERE/vectors.php"
"${PHP[@]}" "$HERE/api.php"
"${PHP[@]}" "$HERE/readme.php"
status=0
"${PHP[@]}" "$HERE/fatal.php" >/dev/null 2>&1 || status=$?
[[ $status == 255 ]] || { echo "a fatal error in a check ended with $status" >&2; exit 1; }
echo "a fatal error in a check ends the script cleanly"
