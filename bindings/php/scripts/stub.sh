#!/usr/bin/env bash
# Makes cb2_arginfo.h from cb2.stub.php, with the generator of PHP itself in
# a container. Run it after every change to the stub.
set -euo pipefail
EXTENSION="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
docker run --rm -v "$EXTENSION:/extension" php:8.4-cli bash -c '
    mkdir /work && cp /extension/cb2.stub.php /work/
    php /usr/local/lib/php/build/gen_stub.php --force-regeneration /work/cb2.stub.php 2>/work/log >/work/log ||
        { cat /work/log; exit 1; }
    cp /work/cb2_arginfo.h /extension/'
echo "wrote cb2_arginfo.h"
