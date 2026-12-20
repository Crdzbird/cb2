#!/usr/bin/env bash
# Packs the extension, builds it from the package as PIE does, and tests it
# with the PHP of this machine, which needs phpize.
#
# usage: check.sh [package] (default a new one)
#
# environment:
#   CB2_ENGINES   see pack.sh
#   PHP_CONFIG    the php-config of another PHP
set -euo pipefail
EXTENSION="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK:?}"' EXIT
PACKAGE="${1:-}"
if [[ -z "$PACKAGE" ]]; then
    bash "$EXTENSION/scripts/pack.sh" "$WORK/dist"
    PACKAGE="$(echo "$WORK"/dist/*.tgz)"
fi
mkdir "$WORK/package"
tar -C "$WORK/package" -xzf "$PACKAGE"
cd "$WORK/package/bindings/php"
PHP_CONFIG="${PHP_CONFIG:-php-config}"
"$("$PHP_CONFIG" --prefix)/bin/phpize" > /dev/null
./configure --with-php-config="$(command -v "$PHP_CONFIG")" > configure.log || { tail -20 configure.log >&2; exit 1; }
make -j4 > make.log 2>&1 || { cat make.log >&2; exit 1; }
if grep -E '\.[ch]:[0-9:]+ warning' make.log; then
    exit 1
fi
PATH="$("$PHP_CONFIG" --prefix)/bin:$PATH" bash "$EXTENSION/tests/run.sh" "$PWD/modules/cb2.so"
