#pragma once

/**
 * kcb2.seal: a local key sealed to a recipient's public key, so that a
 * symmetric token key can be handed to the one party that holds the
 * matching secret, over any channel.
 *
 * The recipient key pair is X-Wing (draft-connolly-cfrg-xwing-kem), the
 * hybrid of ML-KEM-768 and X25519 with the SHA3-256 combiner, used
 * exactly as the draft defines it and checked against its test vectors:
 *
 *   recipient secret  sk, 32 random bytes; SHAKE256(sk, 96) expands to the
 *                     ML-KEM-768 seed (d, z) and the X25519 secret
 *   recipient public  pk = pk_M (1184) || pk_X (32), 1216 bytes
 *   encapsulate       ct = ct_M (1088) || ct_X (32), 1120 bytes, and
 *                     ss = SHA3-256(ss_M || ss_X || ct_X || pk_X || label)
 *
 * The sealed key is the cb2.local construction of local_core.hpp with
 * the header "kcb2.seal." as the domain string, the shared secret ss as
 * the key, the 32-byte local key as the message, no footer and the KEM
 * ciphertext as the implicit assertion, so the tag covers the ciphertext
 * as well as the key:
 *
 *   kcb2.seal. || base64url(ct || n || c || t)        1216 bytes, 1632 characters
 *
 * Key strings follow the other kcb2 strings: kcb2.recipient. || base64url(pk),
 * kcb2.recipient-secret. || base64url(sk), and the id kcb2.rid. over the
 * recipient string. Present only when liboqs provides ML-KEM-768
 * (CB2_HAS_SEAL).
 */

#include "detail/xwing.hpp"

#ifdef CB2_HAS_SEAL

#include "detail/local_core.hpp"
#include "detail/nonce.hpp"
#include "detail/paserk.hpp"
#include "detail/secure.hpp"
#include "keys.hpp"
#include "result.hpp"

#include <sodium.h>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <string>
#include <string_view>

namespace cb2 {

/// A recipient's public key: the X-Wing encapsulation key, 1216 bytes.
class RecipientPublicKey {
public:
    static constexpr std::size_t BYTES = detail::XWing::PK_BYTES;
    static constexpr std::string_view PASERK_HEADER = "kcb2.recipient.";
    static constexpr std::string_view ID_HEADER = "kcb2.rid.";

    [[nodiscard]] static Result<RecipientPublicKey> from_bytes(std::span<const uint8_t> bytes) {
        if (bytes.size() != BYTES) return Failure{Error::argument};
        RecipientPublicKey k;
        k.pk_.assign(bytes.begin(), bytes.end());
        return Result<RecipientPublicKey>::ok(std::move(k));
    }

    [[nodiscard]] static Result<RecipientPublicKey> from_paserk(std::string_view text) {
        RecipientPublicKey k;
        k.pk_.resize(BYTES);
        if (!detail::paserk_decode(PASERK_HEADER, text, k.pk_.data(), BYTES))
            return Failure{Error::argument};
        return Result<RecipientPublicKey>::ok(std::move(k));
    }

    [[nodiscard]] std::string to_paserk() const { return detail::paserk_encode<std::string>(PASERK_HEADER, pk_); }

    /// The kcb2.rid id of this key.
    [[nodiscard]] std::string paserk_id() const { return detail::paserk_id(ID_HEADER, to_paserk()); }

    [[nodiscard]] std::span<const uint8_t> bytes() const noexcept { return pk_; }

private:
    friend class RecipientKey;
    RecipientPublicKey() = default;
    std::vector<uint8_t> pk_;
};

/// A recipient's secret: the 32-byte X-Wing decapsulation key, kept with
/// its expansion so that unsealing does not derive it again. Only the 32
/// bytes ever leave the object, as kcb2.recipient-secret. A key that was
/// moved from holds nothing: assign to it or let it die.
class RecipientKey {
public:
    static constexpr std::size_t BYTES = detail::XWing::SEED_BYTES;
    static constexpr std::string_view PASERK_HEADER = "kcb2.recipient-secret.";

    [[nodiscard]] static Result<RecipientKey> generate() {
        if (!detail::ensure_sodium()) return Failure{Error::internal};
        RecipientKey k;
        detail::fresh_nonce(k.seed_.data(), BYTES);
        return finish(std::move(k));
    }

    /// Imports the 32-byte decapsulation key and expands it.
    [[nodiscard]] static Result<RecipientKey> from_bytes(std::span<const uint8_t> bytes) {
        if (bytes.size() != BYTES) return Failure{Error::argument};
        RecipientKey k;
        std::memcpy(k.seed_.data(), bytes.data(), BYTES);
        return finish(std::move(k));
    }

    [[nodiscard]] static Result<RecipientKey> from_paserk(std::string_view text) {
        RecipientKey k;
        if (!detail::paserk_decode(PASERK_HEADER, text, k.seed_.data(), BYTES)) return Failure{Error::argument};
        return finish(std::move(k));
    }

    /// The kcb2.recipient-secret form, in wiped memory.
    [[nodiscard]] SecureString to_paserk() const {
        return detail::paserk_encode<SecureString>(PASERK_HEADER, seed_.bytes());
    }

    [[nodiscard]] RecipientPublicKey public_key() const {
        const auto pk = expanded_.bytes().last(detail::XWing::PK_BYTES);
        RecipientPublicKey p;
        p.pk_.assign(pk.begin(), pk.end());
        return p;
    }

    /// The kcb2.rid of the public key.
    [[nodiscard]] std::string paserk_id() const { return public_key().paserk_id(); }

#ifdef CB2_TEST_NONCE
    /// The expanded decapsulation key sk_M || sk_X || pk, for the
    /// constant-time probe to mark its secret parts.
    [[nodiscard]] std::span<const uint8_t> expanded_for_testing() const noexcept { return expanded_.bytes(); }
#endif

    [[nodiscard]] RecipientKey clone() const {
        RecipientKey k;
        std::memcpy(k.seed_.data(), seed_.data(), BYTES);
        std::memcpy(k.expanded_.data(), expanded_.data(), detail::XWing::EXPANDED_BYTES);
        return k;
    }

private:
    friend class Seal;
    RecipientKey() = default;

    [[nodiscard]] static Result<RecipientKey> finish(RecipientKey k) {
        if (!detail::ensure_sodium() || !detail::XWing::expand(k.seed_.data(), k.expanded_.data()))
            return Failure{Error::internal};
        return Result<RecipientKey>::ok(std::move(k));
    }

    detail::LockedBlock<BYTES> seed_;
    detail::LockedBlock<detail::XWing::EXPANDED_BYTES> expanded_;
};

/// kcb2.seal: a LocalKey sealed to a recipient and opened by the recipient.
class Seal {
public:
    static constexpr std::string_view HEADER = "kcb2.seal.";
    static constexpr std::size_t CT_BYTES = detail::XWing::CT_BYTES;
    static constexpr std::size_t BODY_BYTES = CT_BYTES + detail::LOCAL_OVERHEAD + LocalKey::BYTES;
    static constexpr std::size_t TEXT_BYTES = HEADER.size() + detail::b64::encoded_len(BODY_BYTES);

    /// Seals key to the recipient with fresh randomness.
    [[nodiscard]] static Result<std::string> seal(const RecipientPublicKey& to, const LocalKey& key) {
        detail::SecureArray<detail::XWing::ESEED_BYTES> eseed;
        detail::SecureArray<detail::LOCAL_NONCE_BYTES> nonce;
        if (!detail::ensure_sodium()) return Failure{Error::internal};
        randombytes_buf(eseed.v, sizeof eseed.v);
        randombytes_buf(nonce.v, sizeof nonce.v);
        return seal_with(to, key, eseed.v, nonce.v);
    }

    /// Opens a kcb2.seal string with the recipient's secret. The key comes
    /// back with its default id.
    [[nodiscard]] static Result<LocalKey> unseal(std::string_view text, const RecipientKey& by) {
        if (text.size() != TEXT_BYTES || text.substr(0, HEADER.size()) != HEADER)
            return Failure{Error::invalid};
        uint8_t body[BODY_BYTES];
        std::size_t n = 0;
        if (!detail::b64::decode(body, sizeof body, text.data() + HEADER.size(), text.size() - HEADER.size(), n) ||
            n != BODY_BYTES)
            return Failure{Error::invalid};
        detail::SecureArray<detail::XWing::SS_BYTES> ss;
        if (!detail::XWing::decaps(by.expanded_.data(), body, ss.v)) return Failure{Error::invalid};
        detail::SecureArray<LocalKey::BYTES> key;
        const Status s = detail::LocalCore::open_body(HEADER, {key.v, LocalKey::BYTES}, {body + CT_BYTES, BODY_BYTES - CT_BYTES},
                                                     ss.v, {}, {body, CT_BYTES});
        if (s != Status::ok) return Failure{to_error(s)};
        return LocalKey::from_bytes({key.v, LocalKey::BYTES});
    }

#ifdef CB2_TEST_NONCE
    [[nodiscard]] static Result<std::string>
    seal_with_randomness_for_testing(const RecipientPublicKey& to, const LocalKey& key,
                                     std::span<const uint8_t> eseed, std::span<const uint8_t> nonce) {
        if (eseed.size() != detail::XWing::ESEED_BYTES || nonce.size() != detail::LOCAL_NONCE_BYTES)
            return Failure{Error::argument};
        return seal_with(to, key, eseed.data(), nonce.data());
    }
#endif

private:
    [[nodiscard]] static Result<std::string> seal_with(const RecipientPublicKey& to, const LocalKey& key,
                                                       const uint8_t* eseed, const uint8_t* nonce) {
        if (!detail::ensure_sodium()) return Failure{Error::internal};
        uint8_t body[BODY_BYTES];
        detail::SecureArray<detail::XWing::SS_BYTES> ss;
        if (!detail::XWing::encaps(to.bytes().data(), eseed, body, ss.v)) return Failure{Error::argument};
        const Status s = detail::LocalCore::seal_body(HEADER, {body + CT_BYTES, BODY_BYTES - CT_BYTES}, ss.v,
                                                     {detail::KeyAccess::local(key), LocalKey::BYTES}, {},
                                                     {body, CT_BYTES}, nonce);
        if (s != Status::ok) return Failure{to_error(s)};
        detail::declassify(body, BODY_BYTES);
        std::string out(TEXT_BYTES, '\0');
        std::memcpy(out.data(), HEADER.data(), HEADER.size());
        detail::b64::encode(out.data() + HEADER.size(), body, BODY_BYTES);
        detail::wipe(body, sizeof body);
        return Result<std::string>::ok(std::move(out));
    }
};

}

#endif
