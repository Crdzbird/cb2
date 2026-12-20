#!/usr/bin/env bash
# Builds the extension cb2 from its package, installs it into the PHP of
# this machine and checks cb2-oauth with it: types, tests and the example.
# Meant for a container such as php:8.4-cli with the repository at any place:
#
#   docker run --rm -v "$PWD:/cb2:ro" php:8.4-cli bash /cb2/oauth/php/scripts/check.sh /cb2/packages/php_cb2-v0.5.0-src.tgz
#
# usage: check.sh <php_cb2-v...-src.tgz>
#
# environment:
#   TOKENS, ISSUER   real tokens, from oauth/keycloak/run.sh
set -euo pipefail
PACKAGE="$(cd "$(dirname "${1:?usage: check.sh <php_cb2-v...-src.tgz>}")" && pwd)/$(basename "$1")"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK:?}"' EXIT

if ! command -v unzip > /dev/null; then
    apt-get -qq update
    apt-get -qq install -y --no-install-recommends git unzip > /dev/null
fi
if ! command -v composer > /dev/null; then
    curl -fsSL -o "$WORK/composer-setup.php" https://getcomposer.org/installer
    php "$WORK/composer-setup.php" --quiet --install-dir=/usr/local/bin --filename=composer
fi

mkdir "$WORK/extension"
tar -C "$WORK/extension" -xzf "$PACKAGE"
(
    cd "$WORK/extension/bindings/php"
    phpize > /dev/null
    ./configure > build.log
    make >> build.log 2>&1 || { cat build.log >&2; exit 1; }
    make install > /dev/null
)
echo extension=cb2 > "$(php -r 'echo PHP_CONFIG_FILE_SCAN_DIR;')/cb2.ini"

mkdir -p "$WORK/oauth" "$WORK/bindings/php"
cp -R "$ROOT/oauth/vectors" "$ROOT/oauth/examples.sh" "$WORK/oauth/"
tar -C "$ROOT/oauth/php" --exclude vendor --exclude composer.lock --exclude .phpunit.cache -cf - . |
    (mkdir "$WORK/oauth/php" && tar -C "$WORK/oauth/php" -xf -)
cp "$ROOT/bindings/php/cb2.stub.php" "$WORK/bindings/php/"
cd "$WORK/oauth/php"
composer validate --strict --no-check-lock
composer install --no-interaction --quiet
composer analyse -- --no-progress --memory-limit=1G
composer test -- --no-progress
bash ../examples.sh php
