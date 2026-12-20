#!/usr/bin/env bash
# Copies the engine of every platform into engines/ of this crate, where
# build.rs takes them from. A published crate has them; git does not, and
# inside the repository build.rs uses engines/ at its root.
#
# usage: bundle_engines.sh
#
# Run scripts/engine/build_engines.sh computers first.
#
# environment:
#   CB2_ENGINES   the folder scripts/engine/build_engines.sh fills;
#                 default engines of the repository
set -euo pipefail
CRATE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENGINES="${CB2_ENGINES:-$(cd "$CRATE/../.." && pwd)/engines}"
rm -rf "${CRATE:?}/engines"
for target in macosx-arm64 macosx-x86_64 linux-x86_64 linux-aarch64; do
    mkdir -p "$CRATE/engines/$target"
    cp "$ENGINES/$target/libcb2_c.a" "$CRATE/engines/$target/"
done
mkdir -p "$CRATE/engines/windows-x86_64"
cp "$ENGINES/windows-x86_64/cb2_c.dll" "$CRATE/engines/windows-x86_64/"
