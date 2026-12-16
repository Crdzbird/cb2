#!/usr/bin/env bash
# Copies the engine of every platform into engines/ of this package, where
# hook/build.dart takes them from. A published package has them; git does
# not, and inside the repository the hook uses engines/ at its root.
#
# usage: bundle_engines.sh [target...]
#
# Without targets it wants all eleven, which is what publishing needs:
# run scripts/engine/build_engines.sh computers phones first.
#
# environment:
#   CB2_ENGINES   the folder scripts/engine/build_engines.sh fills;
#                 default engines of the repository
set -euo pipefail
PACKAGE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENGINES="${CB2_ENGINES:-$(cd "$PACKAGE/../.." && pwd)/engines}"
[[ $# -gt 0 ]] || set -- macosx-arm64 macosx-x86_64 linux-x86_64 linux-aarch64 windows-x86_64 \
    iphoneos-arm64 iphonesimulator-arm64 iphonesimulator-x86_64 \
    android-arm64-v8a android-armeabi-v7a android-x86_64
rm -rf "${PACKAGE:?}/engines"
for target in "$@"; do
    case "$target" in
        windows-*) name=cb2_c.dll ;;
        macosx-* | iphone*) name=libcb2_c.dylib ;;
        *) name=libcb2_c.so ;;
    esac
    mkdir -p "$PACKAGE/engines/$target"
    cp "$ENGINES/$target/$name" "$PACKAGE/engines/$target/$name"
done
