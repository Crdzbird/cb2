#pragma once

/**
 * X-Wing (draft-connolly-cfrg-xwing-kem), the hybrid KEM of ML-KEM-768 and
 * X25519. Present only when liboqs provides ML-KEM-768; CB2_HAS_SEAL says
 * so.
 */

#ifdef CB2_HAS_PQ

#include <oqs/oqs.h>

#if defined(OQS_ENABLE_KEM_ml_kem_768)
#define CB2_HAS_SEAL 1

#include "secure.hpp"
#include "sha3.hpp"

#include <sodium.h>

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace cb2::detail {

/// X-Wing as draft-connolly-cfrg-xwing-kem defines it, on liboqs's
/// ML-KEM-768, cb2's own SHA3 (detail/sha3.hpp) and libsodium's X25519.
class XWing {
public:
    static constexpr std::size_t SEED_BYTES = 32;
    static constexpr std::size_t ML_PK_BYTES = OQS_KEM_ml_kem_768_length_public_key;
    static constexpr std::size_t ML_SK_BYTES = OQS_KEM_ml_kem_768_length_secret_key;
    static constexpr std::size_t ML_CT_BYTES = OQS_KEM_ml_kem_768_length_ciphertext;
    static constexpr std::size_t PK_BYTES = ML_PK_BYTES + 32;
    static constexpr std::size_t CT_BYTES = ML_CT_BYTES + 32;
    static constexpr std::size_t SS_BYTES = 32;
    static constexpr std::size_t ESEED_BYTES = 64;
    /// The expanded decapsulation key: sk_M || sk_X || pk, never transmitted.
    static constexpr std::size_t EXPANDED_BYTES = ML_SK_BYTES + 32 + PK_BYTES;

    static_assert(ML_PK_BYTES == 1184 && ML_SK_BYTES == 2400 && ML_CT_BYTES == 1088 &&
                  OQS_KEM_ml_kem_768_length_shared_secret == 32 &&
                  OQS_KEM_ml_kem_768_length_keypair_seed == 64 &&
                  OQS_KEM_ml_kem_768_length_encaps_seed == 32);

    /// expandDecapsulationKey: writes sk_M || sk_X || pk_M || pk_X.
    [[nodiscard]] static bool expand(const uint8_t seed[SEED_BYTES], uint8_t* expanded) noexcept {
        SecureArray<96> e;
        Keccak::shake256(e.v, 96, seed, SEED_BYTES);
        uint8_t* sk_m = expanded;
        uint8_t* sk_x = expanded + ML_SK_BYTES;
        uint8_t* pk_m = expanded + ML_SK_BYTES + 32;
        uint8_t* pk_x = pk_m + ML_PK_BYTES;
        if (OQS_KEM_ml_kem_768_keypair_derand(pk_m, sk_m, e.v) != OQS_SUCCESS) return false;
        std::memcpy(sk_x, e.v + 64, 32);
        return crypto_scalarmult_curve25519_base(pk_x, sk_x) == 0;
    }

    /// EncapsulateDerand with a 64-byte eseed: the first 32 bytes drive
    /// ML-KEM, the last 32 are the X25519 ephemeral secret.
    [[nodiscard]] static bool encaps(const uint8_t pk[PK_BYTES], const uint8_t eseed[ESEED_BYTES],
                                     uint8_t ct[CT_BYTES], uint8_t ss[SS_BYTES]) noexcept {
        const uint8_t* pk_m = pk;
        const uint8_t* pk_x = pk + ML_PK_BYTES;
        uint8_t* ct_m = ct;
        uint8_t* ct_x = ct + ML_CT_BYTES;
        SecureArray<32> ss_m;
        SecureArray<32> ss_x;
        if (crypto_scalarmult_curve25519_base(ct_x, eseed + 32) != 0) return false;
        const int zero = crypto_scalarmult_curve25519(ss_x.v, eseed + 32, pk_x);
        declassify(&zero, sizeof zero);
        if (zero != 0 || OQS_KEM_ml_kem_768_encaps_derand(ct_m, ss_m.v, pk_m, eseed) != OQS_SUCCESS)
            return false;
        combine(ss_m.v, ss_x.v, ct_x, pk_x, ss);
        return true;
    }

    /// Decapsulate with the expanded key of expand().
    [[nodiscard]] static bool decaps(const uint8_t* expanded, const uint8_t ct[CT_BYTES],
                                     uint8_t ss[SS_BYTES]) noexcept {
        const uint8_t* sk_m = expanded;
        const uint8_t* sk_x = expanded + ML_SK_BYTES;
        const uint8_t* pk_x = expanded + ML_SK_BYTES + 32 + ML_PK_BYTES;
        const uint8_t* ct_m = ct;
        const uint8_t* ct_x = ct + ML_CT_BYTES;
        SecureArray<32> ss_m;
        SecureArray<32> ss_x;
        if (OQS_KEM_ml_kem_768_decaps(ss_m.v, ct_m, sk_m) != OQS_SUCCESS) return false;
        const int zero = crypto_scalarmult_curve25519(ss_x.v, sk_x, ct_x);
        declassify(&zero, sizeof zero);
        if (zero != 0) return false;
        combine(ss_m.v, ss_x.v, ct_x, pk_x, ss);
        return true;
    }

private:
    static void combine(const uint8_t ss_m[32], const uint8_t ss_x[32], const uint8_t ct_x[32],
                        const uint8_t pk_x[32], uint8_t ss[32]) noexcept {
        static constexpr uint8_t LABEL[6] = {0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c};
        SecureArray<32 + 32 + 32 + 32 + 6> in;
        std::memcpy(in.v, ss_m, 32);
        std::memcpy(in.v + 32, ss_x, 32);
        std::memcpy(in.v + 64, ct_x, 32);
        std::memcpy(in.v + 96, pk_x, 32);
        std::memcpy(in.v + 128, LABEL, 6);
        Keccak::sha3_256(ss, in.v, sizeof in.v);
    }
};

}

#endif
#endif
