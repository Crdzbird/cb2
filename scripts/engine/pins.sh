# The versions and the SHA-256 of the sources every cb2 engine is built
# from. This is the only place they are written down: build_deps.sh reads
# them for Apple, Android, Linux, Windows and WebAssembly, and rebuilds a
# prefix when they change.
LIBSODIUM_VERSION="1.0.22"
LIBSODIUM_SHA256="adbdd8f16149e81ac6078a03aca6fc03b592b89ef7b5ed83841c086191be3349"
LIBSODIUM_URL="https://download.libsodium.org/libsodium/releases/libsodium-$LIBSODIUM_VERSION.tar.gz"
BLAKE3_VERSION="1.8.9"
BLAKE3_SHA256="e5c4e4cc0cf38530aa34ed9db3579e0bcfb8a130029f724196a7e8ec9be69748"
BLAKE3_URL="https://github.com/BLAKE3-team/BLAKE3/archive/refs/tags/$BLAKE3_VERSION.tar.gz"
LIBOQS_VERSION="0.17.0"
LIBOQS_SHA256="1f80061524a1db057e18197492cb5dc7aeea6210d24050fb314e2c94c22e11e7"
LIBOQS_URL="https://github.com/open-quantum-safe/liboqs/archive/refs/tags/$LIBOQS_VERSION.tar.gz"
# The container the Linux engines are built in. Its C library is glibc 2.28,
# so they load on every distribution since RHEL 8, Debian 10 and Ubuntu
# 20.04.
MANYLINUX_X86_64="quay.io/pypa/manylinux_2_28_x86_64@sha256:a68affc83eb85ea2d53c3ae9a72166148da53633b0a0e78b09b4ada08d958f5e"
MANYLINUX_AARCH64="quay.io/pypa/manylinux_2_28_aarch64@sha256:daedec8eee37001857cff8e048a301ccb6b70ac8e3c7200b6c431a8748028e96"
