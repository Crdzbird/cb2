#pragma once

/**
 * The key types. Each purpose has its own type, so a local key cannot be
 * handed to the public functions or the other way round, and the raw bytes
 * of a key are reachable only through detail::KeyAccess, never from the
 * token API. Every key carries an optional key id (by default its PASERK
 * id) that the claims layer binds into the token footer and compares in
 * constant time.
 *
 * PASERK forms (kcb2.local, kcb2.public, kcb2.secret) and ids (kcb2.lid, kcb2.pid)
 * follow the PASERK shape: header || base64url(bytes), and an id is
 * header || base64url(BLAKE3(id-header || paserk)[0..33]).
 *
 *   LocalKey   32 bytes, kcb2.local, id kcb2.lid
 *   PublicKey  1984 bytes: Ed25519 pk (32) || ML-DSA-65 pk (1952), kcb2.public, id kcb2.pid
 *   SecretKey  6048 bytes: Ed25519 sk (64) || ML-DSA-65 sk (4032) || ML-DSA-65 pk (1952),
 *              kcb2.secret, id kcb2.pid of its public key
 *
 * The secret key carries its public key so that signing can bind the key
 * id without a second object, and so that a stored kcb2.secret alone
 * restores the pair. Importing a secret key checks that the two public
 * halves it carries belong to the two secret halves, so a corrupted or
 * tampered key file is refused at import rather than producing tokens
 * nothing verifies. PublicKey and SecretKey exist only under
 * CB2_HAS_PQ.
 *
 * A local key must be uniformly random. Its default key id is a fast hash
 * of the key bytes and travels in clear in every token footer, so a key
 * with little entropy (a password, a password hash, a counter) can be
 * tested against one token at the cost of one short hash per guess. The
 * importers refuse the one weak key they can recognise, a key whose bytes
 * are all equal; everything else is the caller's responsibility.
 *
 * The bytes of a LocalKey and of a SecretKey are locked in memory for the
 * life of the object (sodium_mlock: no swapping, and no core dump where
 * the platform supports it) and wiped and unlocked when it dies; moving a
 * key moves the pointer to that memory and never the bytes. The lock
 * is best effort: a platform without it, or a limit that refuses it,
 * leaves the key wiped on release but swappable in between.
 */

#include "detail/key_id.hpp"
#include "detail/nonce.hpp"
#include "detail/paserk.hpp"
#include "detail/pq.hpp"
#include "detail/secure.hpp"
#include "result.hpp"

#include <sodium.h>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cb2 {

namespace detail {

/// Whether every byte of a key is the same byte: the one weak key an
/// importer can recognise without knowing where the key came from.
[[nodiscard]] inline bool constant_bytes(const uint8_t* p, std::size_t n) noexcept {
    unsigned diff = 0;
    for (std::size_t i = 1; i < n; ++i) diff |= static_cast<unsigned>(p[i] ^ p[0]);
    const bool weak = diff == 0;
    declassify(&weak, sizeof weak);
    return weak;
}

struct KeyAccess;

}

/// A 32-byte symmetric key for cb2.local tokens and kcb2.local-wrap. A key
/// that was moved from holds nothing: assign to it or let it die.
class LocalKey : public detail::Identified<LocalKey> {
public:
    static constexpr std::size_t BYTES = 32;
    static constexpr std::string_view PASERK_HEADER = "kcb2.local.";
    static constexpr std::string_view ID_HEADER = "kcb2.lid.";

    /// A fresh key from libsodium's CSPRNG.
    [[nodiscard]] static Result<LocalKey> generate() {
        if (!detail::ensure_sodium()) return Failure{Error::internal};
        LocalKey k;
        detail::fresh_nonce(k.k_.data(), BYTES);
        return finish(std::move(k));
    }

    /// Imports exactly 32 uniformly random bytes. A key whose bytes are
    /// all equal is refused with argument; see the file comment on why
    /// a key must not be derived from low-entropy material.
    [[nodiscard]] static Result<LocalKey> from_bytes(std::span<const uint8_t> bytes) {
        if (bytes.size() != BYTES || detail::constant_bytes(bytes.data(), BYTES)) return Failure{Error::argument};
        LocalKey k;
        std::memcpy(k.k_.data(), bytes.data(), BYTES);
        return finish(std::move(k));
    }

    /// Imports a kcb2.local PASERK string, with the same weak-key check.
    [[nodiscard]] static Result<LocalKey> from_paserk(std::string_view text) {
        LocalKey k;
        if (!detail::paserk_decode(PASERK_HEADER, text, k.k_.data(), BYTES) ||
            detail::constant_bytes(k.k_.data(), BYTES))
            return Failure{Error::argument};
        return finish(std::move(k));
    }

    /// The kcb2.local form, in wiped memory.
    [[nodiscard]] SecureString to_paserk() const {
        return detail::paserk_encode<SecureString>(PASERK_HEADER, k_.bytes());
    }

    /// The kcb2.lid id of this key.
    [[nodiscard]] std::string paserk_id() const { return detail::paserk_id(ID_HEADER, to_paserk()); }

    /// An explicit copy; keys are never copied implicitly.
    [[nodiscard]] LocalKey clone() const {
        LocalKey k;
        std::memcpy(k.k_.data(), k_.data(), BYTES);
        k.bind_id(key_id());
        return k;
    }

private:
    friend struct detail::KeyAccess;
    LocalKey() = default;

    [[nodiscard]] static Result<LocalKey> finish(LocalKey k) {
        k.bind_id(k.paserk_id());
        return Result<LocalKey>::ok(std::move(k));
    }

    detail::LockedBlock<BYTES> k_;
};

#ifdef CB2_HAS_PQ

/// The hybrid verification key: Ed25519 || ML-DSA-65.
class PublicKey : public detail::Identified<PublicKey> {
public:
    static constexpr std::size_t ED_BYTES = crypto_sign_PUBLICKEYBYTES;
    static constexpr std::size_t ML_BYTES = detail::MlDsa65::PUBLIC_BYTES;
    static constexpr std::size_t BYTES = ED_BYTES + ML_BYTES;
    static constexpr std::string_view PASERK_HEADER = "kcb2.public.";
    static constexpr std::string_view ID_HEADER = "kcb2.pid.";

    [[nodiscard]] static Result<PublicKey> from_bytes(std::span<const uint8_t> bytes) {
        if (bytes.size() != BYTES) return Failure{Error::argument};
        PublicKey k;
        k.pk_.assign(bytes.begin(), bytes.end());
        k.bind_id(k.paserk_id());
        return Result<PublicKey>::ok(std::move(k));
    }

    [[nodiscard]] static Result<PublicKey> from_paserk(std::string_view text) {
        PublicKey k;
        k.pk_.resize(BYTES);
        if (!detail::paserk_decode(PASERK_HEADER, text, k.pk_.data(), BYTES)) return Failure{Error::argument};
        k.bind_id(k.paserk_id());
        return Result<PublicKey>::ok(std::move(k));
    }

    [[nodiscard]] std::string to_paserk() const {
        return detail::paserk_encode<std::string>(PASERK_HEADER, pk_);
    }

    /// The kcb2.pid id of this key.
    [[nodiscard]] std::string paserk_id() const { return detail::paserk_id(ID_HEADER, to_paserk()); }

    /// The raw 1984 bytes; public, so freely readable.
    [[nodiscard]] std::span<const uint8_t> bytes() const noexcept { return pk_; }

private:
    friend struct detail::KeyAccess;
    friend class SecretKey;
    PublicKey() = default;

    std::vector<uint8_t> pk_;
};

/// The hybrid signing key: Ed25519 sk || ML-DSA-65 sk || ML-DSA-65 pk. A
/// key that was moved from holds nothing: assign to it or let it die.
class SecretKey : public detail::Identified<SecretKey> {
public:
    static constexpr std::size_t ED_BYTES = crypto_sign_SECRETKEYBYTES;
    static constexpr std::size_t ML_BYTES = detail::MlDsa65::SECRET_BYTES;
    static constexpr std::size_t BYTES = ED_BYTES + ML_BYTES + detail::MlDsa65::PUBLIC_BYTES;
    static constexpr std::string_view PASERK_HEADER = "kcb2.secret.";

    /// A fresh pair from libsodium (Ed25519) and liboqs (ML-DSA-65).
    [[nodiscard]] static Result<SecretKey> generate() {
        if (!detail::ensure_sodium()) return Failure{Error::internal};
        SecretKey k;
        uint8_t* sk = k.sk_.data();
        uint8_t ed_pk[crypto_sign_PUBLICKEYBYTES];
        if (crypto_sign_keypair(ed_pk, sk) != 0 || !detail::MlDsa65::keypair(sk + ED_BYTES + ML_BYTES, sk + ED_BYTES))
            return Failure{Error::internal};
        return finish(std::move(k));
    }

    /// Imports exactly 6048 bytes and checks them: the Ed25519 public
    /// half must be the one its seed derives and the ML-DSA public half
    /// must verify a signature its secret half makes. A key that fails is
    /// argument.
    [[nodiscard]] static Result<SecretKey> from_bytes(std::span<const uint8_t> bytes) {
        if (bytes.size() != BYTES) return Failure{Error::argument};
        SecretKey k;
        std::memcpy(k.sk_.data(), bytes.data(), BYTES);
        if (!k.consistent()) return Failure{Error::argument};
        return finish(std::move(k));
    }

    /// Imports a kcb2.secret PASERK string with the same checks.
    [[nodiscard]] static Result<SecretKey> from_paserk(std::string_view text) {
        SecretKey k;
        if (!detail::paserk_decode(PASERK_HEADER, text, k.sk_.data(), BYTES) || !k.consistent())
            return Failure{Error::argument};
        return finish(std::move(k));
    }

    /// Whether the public halves this key carries belong to its secret
    /// halves. Costs one Ed25519 key derivation and one ML-DSA sign and
    /// verify; the importers call it, generate() does not need to.
    [[nodiscard]] bool consistent() const noexcept {
        if (!detail::ensure_sodium()) return false;
        const uint8_t* sk = sk_.data();
        uint8_t ed_pk[crypto_sign_PUBLICKEYBYTES];
        detail::SecureArray<crypto_sign_SECRETKEYBYTES> derived;
        if (crypto_sign_seed_keypair(ed_pk, derived.v, sk) != 0) return false;
        if (sodium_memcmp(ed_pk, sk + crypto_sign_SEEDBYTES, crypto_sign_PUBLICKEYBYTES) != 0) return false;
        static constexpr uint8_t PROBE[] = "cb2 secret key self-test";
        const std::span<const uint8_t> ctx = detail::as_bytes(SELF_TEST_CONTEXT);
        uint8_t sig[detail::MlDsa65::SIG_BYTES];
        if (!detail::MlDsa65::sign(sig, PROBE, sizeof PROBE, ctx, sk + ED_BYTES)) return false;
        return detail::MlDsa65::verify(PROBE, sizeof PROBE, sig, sizeof sig, ctx, sk + ED_BYTES + ML_BYTES);
    }

    /// The kcb2.secret form, in wiped memory.
    [[nodiscard]] SecureString to_paserk() const {
        return detail::paserk_encode<SecureString>(PASERK_HEADER, sk_.bytes());
    }

    /// The matching public key, carrying the same key id.
    [[nodiscard]] PublicKey public_key() const {
        const std::span<const uint8_t> sk = sk_.bytes();
        const auto ed = sk.subspan(crypto_sign_SEEDBYTES, PublicKey::ED_BYTES);
        const auto ml = sk.last(PublicKey::ML_BYTES);
        PublicKey p;
        p.pk_.reserve(PublicKey::BYTES);
        p.pk_.insert(p.pk_.end(), ed.begin(), ed.end());
        p.pk_.insert(p.pk_.end(), ml.begin(), ml.end());
        p.bind_id(key_id() ? key_id() : std::optional<std::string>(p.paserk_id()));
        return p;
    }

    [[nodiscard]] SecretKey clone() const {
        SecretKey k;
        std::memcpy(k.sk_.data(), sk_.data(), BYTES);
        k.bind_id(key_id());
        return k;
    }

private:
    friend struct detail::KeyAccess;
    SecretKey() = default;

    /// The ML-DSA context of the self-test signature, so that it can never
    /// be mistaken for a token signature.
    static constexpr std::string_view SELF_TEST_CONTEXT = "kcb2.secret.self-test";

    [[nodiscard]] static Result<SecretKey> finish(SecretKey k) {
        k.bind_id(k.public_key().paserk_id());
        return Result<SecretKey>::ok(std::move(k));
    }

    detail::LockedBlock<BYTES> sk_;
};

#endif

namespace detail {

/// The only way the token code reaches raw key bytes.
struct KeyAccess {
    [[nodiscard]] static const uint8_t* local(const LocalKey& k) noexcept { return k.k_.data(); }
#ifdef CB2_HAS_PQ
    [[nodiscard]] static const uint8_t* ed_public(const PublicKey& k) noexcept { return k.pk_.data(); }
    [[nodiscard]] static const uint8_t* ml_public(const PublicKey& k) noexcept {
        return k.pk_.data() + PublicKey::ED_BYTES;
    }
    [[nodiscard]] static const uint8_t* ed_secret(const SecretKey& k) noexcept { return k.sk_.data(); }
    [[nodiscard]] static const uint8_t* ml_secret(const SecretKey& k) noexcept {
        return k.sk_.data() + SecretKey::ED_BYTES;
    }
#endif
};

}

}
