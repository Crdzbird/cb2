#!/usr/bin/env bash
# Builds what a release has: one wheel for every platform whose engine is
# in the folder of scripts/engine/build_computers.sh, and the source
# distribution.
#
# usage: bash bindings/python/scripts/build_packages.sh [output directory]
#
# environment:
#   CB2_ENGINES   the folder of engines; default engines of the repository
#   PYTHON        a Python that has the module build; default python3
set -euo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
export CB2_ENGINES="${CB2_ENGINES:-$(cd "$HERE/../.." && pwd)/engines}"
OUT="${1:-$HERE/dist}"
PYTHON="${PYTHON:-python3}"
for target in macosx-arm64 macosx-x86_64 linux-x86_64 linux-aarch64 windows-x86_64; do
    if [[ ! -d "$CB2_ENGINES/$target" ]]; then
        echo "no engine for $target, so no wheel" >&2
        continue
    fi
    CB2_PYTHON_TARGET="$target" "$PYTHON" -m build --wheel --outdir "$OUT" "$HERE"
done
"$PYTHON" -m build --sdist --outdir "$OUT" "$HERE"
