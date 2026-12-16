#!/usr/bin/env bash
# Installs the cb2 source distribution into a fresh virtual environment in
# a temporary directory, which compiles the engine, and runs the tests
# that come with it. Needs what README.md lists for building from source.
#
#   bash bindings/python/scripts/check_sdist.sh dist/cb2-*.tar.gz
set -euo pipefail

sdist="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
work="$(mktemp -d)"
trap 'rm -rf "${work:?}"' EXIT
unset CB2_C_LIBRARY CB2_ENGINES CB2_PYTHON_TARGET PYTHONPATH

cd "$work"
tar -xf "$sdist" --strip-components=1
mv src unused
"${PYTHON:-python3}" -m venv venv
venv/bin/python -m pip install -q "$sdist" pytest
venv/bin/python -m pytest -q -p no:cacheprovider tests
venv/bin/python examples/token_service.py
