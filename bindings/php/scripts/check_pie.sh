#!/usr/bin/env bash
# Installs the extension with PIE, from the package in packages/, and tests
# it. For a container such as php:8.4-cli with the repository at any place.
#
# PIE downloads a package only for a tag, so here it gets the unpacked one
# as a local repository. The rest is what a user's PIE does.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
apt-get -qq update
apt-get -qq install -y --no-install-recommends git libtool unzip > /dev/null
php -r 'copy("https://github.com/php/pie/releases/latest/download/pie.phar", "/usr/local/bin/pie");'
chmod +x /usr/local/bin/pie
mkdir /package
tar -C /package -xzf "$ROOT"/packages/php_cb2-*-src.tgz
cd /root
pie repository:add path /package > /dev/null
pie install crdzbird/cb2:@dev --suppress-download-url-method pre-packaged-source
php -r 'exit(extension_loaded("cb2") ? 0 : 1);'
php --ri cb2
