#pragma once

/**
 * ML-DSA-65 (FIPS 204) through liboqs, present only when CB2_HAS_PQ is
 * defined. The functions of the algorithm are called by name, not through
 * the table of algorithms of liboqs, so there is no object to create and
 * nothing that can be missing when the program runs: a liboqs without
 * ML-DSA-65, or with other sizes than this library pins in its wire
 * format, fails the build. Every signature is made and checked with a
 * context string, so a signature made for one purpose never verifies for
 * another, whatever else the same key signs.
 */

#ifdef CB2_HAS_PQ

#include <oqs/oqs.h>

#ifndef OQS_ENABLE_SIG_ml_dsa_65
#error "cb2: this liboqs was built without ML-DSA-65 (OQS_ENABLE_SIG_ml_dsa_65)"
#endif

#include <cstddef>
#include <cstdint>
#include <span>

namespace cb2::detail {

class MlDsa65 {
public:
    static constexpr std::size_t PUBLIC_BYTES = 1952;
    static constexpr std::size_t SECRET_BYTES = 4032;
    static constexpr std::size_t SIG_BYTES = 3309;
    /// FIPS 204 bounds the context string at 255 bytes.
    static constexpr std::size_t MAX_CTX_BYTES = 255;

    static_assert(OQS_SIG_ml_dsa_65_length_public_key == PUBLIC_BYTES &&
                  OQS_SIG_ml_dsa_65_length_secret_key == SECRET_BYTES &&
                  OQS_SIG_ml_dsa_65_length_signature == SIG_BYTES);

    [[nodiscard]] static bool keypair(uint8_t* pk, uint8_t* sk) noexcept {
        return OQS_SIG_ml_dsa_65_keypair(pk, sk) == OQS_SUCCESS;
    }

    /// Writes exactly SIG_BYTES to sig: the FIPS 204 signature of m under
    /// the context string ctx.
    [[nodiscard]] static bool sign(uint8_t* sig, const uint8_t* m, std::size_t mlen,
                                   std::span<const uint8_t> ctx, const uint8_t* sk) noexcept {
        std::size_t len = 0;
        return ctx.size() <= MAX_CTX_BYTES &&
               OQS_SIG_ml_dsa_65_sign_with_ctx_str(sig, &len, m, mlen, ctx.data(), ctx.size(), sk) == OQS_SUCCESS &&
               len == SIG_BYTES;
    }

    [[nodiscard]] static bool verify(const uint8_t* m, std::size_t mlen, const uint8_t* sig,
                                     std::size_t siglen, std::span<const uint8_t> ctx,
                                     const uint8_t* pk) noexcept {
        return siglen == SIG_BYTES && ctx.size() <= MAX_CTX_BYTES &&
               OQS_SIG_ml_dsa_65_verify_with_ctx_str(m, mlen, sig, siglen, ctx.data(), ctx.size(), pk) == OQS_SUCCESS;
    }
};

}

#endif
