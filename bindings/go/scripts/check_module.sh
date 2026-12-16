#!/usr/bin/env bash
# Takes the module out of the repository, as go get delivers it, and there
# runs its tests and the quick start of README.md in a program of its own
# that vendors the module. Nothing but Go and a C compiler may be needed.
#
# usage: bash bindings/go/scripts/check_module.sh [directory]
#
# With a directory it runs nothing but leaves the two programs there,
# module.test and quickstart, built for the GOOS, GOARCH and CC that are
# set.
set -euo pipefail
MODULE="$(cd "$(dirname "$0")/.." && pwd)"
NAME=github.com/Crdzbird/cb2/bindings/go
OUT="${1:+$(cd "$1" && pwd)}"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK:?}"' EXIT
export CGO_ENABLED=1
EXE="$(go env GOEXE)"
native() { if command -v cygpath > /dev/null; then cygpath -m "$1"; else printf '%s' "$1"; fi; }

mkdir "$WORK/module" "$WORK/app"
tar -cf - -C "$MODULE" --exclude ./bench . | tar -xf - -C "$WORK/module"
awk '/^```go$/ { on = 1; next } /^```$/ { if (on) exit } on' "$MODULE/README.md" > "$WORK/app/main.go"
cd "$WORK/app"
go mod init example.com/quickstart 2> "$WORK/log"
go mod edit -require "$NAME@v0.0.0" -replace "$NAME=$(native "$WORK/module")"
go mod vendor
rm -rf "${WORK:?}/module/examples"
go build -mod=vendor -o "$WORK/quickstart$EXE" .
cd "$WORK/module"
go test -c -o "$WORK/module.test$EXE" .
if [[ -n "$OUT" ]]; then
    cp "$WORK/quickstart$EXE" "$WORK/module.test$EXE" "$OUT/"
    exit 0
fi
"$WORK/quickstart$EXE"
"$WORK/module.test$EXE"
