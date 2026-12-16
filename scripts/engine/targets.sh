# What the engine scripts need to know about a target, sourced by them.

# The triple of an Apple target such as iphonesimulator-arm64, with the
# deployment target of every cb2 engine: macOS 11, iOS 15, watchOS 10.
apple_triple() {
    local arch="${1#*-}"
    case "${1%%-*}" in
        macosx) echo "$arch-apple-macos11.0" ;;
        iphoneos) echo "$arch-apple-ios15.0" ;;
        iphonesimulator) echo "$arch-apple-ios15.0-simulator" ;;
        watchos) echo "$arch-apple-watchos10.0" ;;
        watchsimulator) echo "$arch-apple-watchos10.0-simulator" ;;
        *) return 1 ;;
    esac
}

# The NDK: ANDROID_NDK_HOME when set, else the newest one under
# $ANDROID_HOME/ndk (or $ANDROID_SDK_ROOT/ndk).
find_ndk() {
    if [[ -n "${ANDROID_NDK_HOME:-}" ]]; then
        echo "$ANDROID_NDK_HOME"
        return
    fi
    local sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
    if [[ -z "$sdk" || ! -d "$sdk/ndk" ]]; then
        echo "set ANDROID_NDK_HOME, or ANDROID_HOME to an SDK with an NDK" >&2
        exit 1
    fi
    echo "$sdk/ndk/$(basename -a "$sdk"/ndk/* | sort -V | tail -1)"
}

# The functions of cb2_c.h, one per line and sorted: what an engine
# exports, and all it exports.
cb2_functions() {
    sed -nE 's/^CB2_API[^(]*[^a-z0-9_](cb2_[a-z0-9_]+)\(.*/\1/p' "$1/bindings/c/include/cb2_c.h" | LC_ALL=C sort -u
}
