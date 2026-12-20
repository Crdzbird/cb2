#!/usr/bin/env bash
# Runs the example of each language, oauth/*/examples/three-ways, and checks
# that all of them print oauth/vectors/three_ways.txt.
#
# usage: examples.sh [js|python|java|dotnet|go|rust|php]... (default all)
#
# environment:
#   PYTHON   a Python with cb2 and cb2-oauth; default python3
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PYTHON="${PYTHON:-python3}"

run() {
    case "$1" in
        js) cd "$HERE/js" && node examples/three-ways.mjs ;;
        python) cd "$HERE/python" && "$PYTHON" examples/three_ways.py ;;
        java) cd "$HERE/../bindings/java" && ./gradlew --no-daemon -q :cb2-oauth:threeWays ;;
        dotnet) cd "$HERE/dotnet" && dotnet run --project examples/ThreeWays ;;
        go) cd "$HERE/go" && go run ./examples/threeways ;;
        rust) cd "$HERE/rust" && cargo run --quiet --example three_ways ;;
        php) cd "$HERE/php" && php examples/three_ways.php ;;
        *) echo "examples.sh: no language $1" >&2; return 2 ;;
    esac
}

[[ $# -gt 0 ]] || set -- js python java dotnet go rust php
for language in "$@"; do
    diff <(run "$language" | tr -d '\r') "$HERE/vectors/three_ways.txt"
    echo "$language: the three ways"
done
