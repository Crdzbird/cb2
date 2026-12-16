#pragma once

/**
 * The XChaCha20 of the local construction. It is libsodium's. With
 * CB2_OPENSSL_CHACHA (the CMake default on native builds) a message of
 * OPENSSL_CHACHA_MIN_BYTES or more goes through OpenSSL's ChaCha20
 * instead, after libsodium's HChaCha20: the same keystream byte for byte,
 * which the test suite checks across the threshold, from an implementation
 * that uses the CPU's vector unit where libsodium's does not. Short
 * messages stay on libsodium, whose call has no setup cost. When the
 * linked OpenSSL has no ChaCha20 (a build configured with no-chacha, or a
 * provider set without it), every message stays on libsodium.
 */

#include "secure.hpp"

#include <sodium.h>

#ifdef CB2_OPENSSL_CHACHA
#include <openssl/evp.h>
#endif

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace cb2::detail {

/// Messages of this many bytes or more use OpenSSL's ChaCha20 when the
/// build enables it; below it libsodium's call is the cheaper one.
inline constexpr std::size_t OPENSSL_CHACHA_MIN_BYTES = 512;

/// out = in XOR XChaCha20(ek, n2), libsodium.
[[nodiscard]] inline bool xchacha20_xor_sodium(uint8_t* out, const uint8_t* in, std::size_t n,
                                               const uint8_t* n2, const uint8_t* ek) noexcept {
    return n == 0 || crypto_stream_xchacha20_xor(out, in, n, n2, ek) == 0;
}

#ifdef CB2_OPENSSL_CHACHA
/// The same keystream through OpenSSL's cipher: HChaCha20 of the key and
/// the first 16 nonce bytes (libsodium's crypto_core_hchacha20), then
/// ChaCha20 under that subkey with the IETF nonce layout, four zero bytes
/// and the last 8 nonce bytes, counter 0. Identical to the 64-bit counter
/// form for every length this library accepts. in and out are equal or
/// disjoint. A null cipher, an OpenSSL without ChaCha20, falls back to
/// libsodium, which yields the same bytes.
[[nodiscard]] inline bool xchacha20_xor_evp(const EVP_CIPHER* cipher, uint8_t* out, const uint8_t* in,
                                            std::size_t n, const uint8_t* n2, const uint8_t* ek) noexcept {
    if (cipher == nullptr) return xchacha20_xor_sodium(out, in, n, n2, ek);
    if (n == 0) return true;
    if (n > static_cast<std::size_t>(INT32_MAX)) return false;
    SecureArray<32> sub;
    if (crypto_core_hchacha20(sub.v, n2, ek, nullptr) != 0) return false;
    uint8_t iv[16] = {};
    std::memcpy(iv + 8, n2 + 16, 8);
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    int len = 0;
    const bool ok = ctx != nullptr && EVP_EncryptInit_ex(ctx, cipher, nullptr, sub.v, iv) == 1 &&
                    EVP_EncryptUpdate(ctx, out, &len, in, static_cast<int>(n)) == 1 &&
                    static_cast<std::size_t>(len) == n;
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

/// xchacha20_xor_evp with the ChaCha20 of OpenSSL's default library
/// context, fetched once.
[[nodiscard]] inline bool xchacha20_xor_openssl(uint8_t* out, const uint8_t* in, std::size_t n,
                                                const uint8_t* n2, const uint8_t* ek) noexcept {
    static EVP_CIPHER* const cipher = EVP_CIPHER_fetch(nullptr, "ChaCha20", nullptr);
    return xchacha20_xor_evp(cipher, out, in, n, n2, ek);
}
#endif

/// The XChaCha20 the local construction uses: libsodium below the
/// threshold, OpenSSL at or above it when the build enables it.
[[nodiscard]] inline bool xchacha20_xor(uint8_t* out, const uint8_t* in, std::size_t n,
                                        const uint8_t* n2, const uint8_t* ek) noexcept {
#ifdef CB2_OPENSSL_CHACHA
    if (n >= OPENSSL_CHACHA_MIN_BYTES) return xchacha20_xor_openssl(out, in, n, n2, ek);
#endif
    return xchacha20_xor_sodium(out, in, n, n2, ek);
}

}
