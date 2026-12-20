#!/usr/bin/env bash
# Uses the crate as crates.io delivers it, from a program of its own outside
# the repository. Cargo and a linker are all it needs.
# Run bundle_engines.sh first.
#
# usage: check_crate.sh
set -euo pipefail
CRATE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK:?}"' EXIT
unset CB2_LIB_DIR CB2_ENGINES
cd "$CRATE"
cargo package --allow-dirty --no-verify --target-dir "$WORK/target"
packed=("$WORK"/target/package/cb2-token-*.crate)
size="$(wc -c < "${packed[0]}" | tr -d ' ')"
echo "the crate has $size bytes; crates.io takes 10485760"
[[ "$size" -lt 10485760 ]]
tar -xzf "${packed[0]}" -C "$WORK"
mv "$WORK"/cb2-token-[0-9]* "$WORK/cb2-token"
cargo new --quiet --vcs none "$WORK/app"
cp "$CRATE/examples/token_tour.rs" "$WORK/app/src/main.rs"
cd "$WORK/app"
cargo add --quiet --path ../cb2-token
cargo add --quiet serde --features derive
cargo add --quiet serde_json
cargo run --quiet --release | tee said.txt
grep -q 'opened again:    refused, replayed' said.txt
grep -q 'a stolen token:  refused, missing_proof' said.txt
