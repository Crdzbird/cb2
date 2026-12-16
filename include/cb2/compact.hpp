#pragma once

/**
 * cb3: compact claims tokens, the experimental header family of
 * PROTOCOL.md section 15.
 *
 * cb3.local and cb3.public are the cb2.local and cb2.public constructions
 * unchanged under new headers: the same 32-byte nonce, key derivation and
 * 32-byte keyed-BLAKE3 tag, the same Ed25519 and ML-DSA-65 signature pair
 * with the header as the FIPS 204 context. Only the encoding differs. The
 * message is the claims in CBOR (compact_claims.hpp). The footer is the
 * 16-byte key digest BLAKE3("kcb3.kid." || key id), authenticated like any
 * footer.
 *
 * With a ClaimTable (section 15.5), an iss or aud found in the table is
 * written as its index and the table's digest is bound into the
 * implicit assertion, so the token opens only under the same table.
 *
 * Validation is the cb2 order: rules, size limit, authentication, then
 * parsing, then the claims rules and the holder proof, with the same
 * verdicts. A cb3 token never opens under a cb2 header nor the reverse:
 * the header is in the key derivation, the PAE and the ML-DSA context.
 */

#include "claim_table.hpp"
#include "claims.hpp"
#include "compact_claims.hpp"
#include "detail/base64url.hpp"
#include "detail/blake3.hpp"
#include "detail/key_id.hpp"
#include "detail/local_core.hpp"
#include "detail/public_core.hpp"
#include "detail/secure.hpp"
#include "detail/token_checks.hpp"
#include "detail/token_text.hpp"
#include "keys.hpp"
#include "local.hpp"
#include "result.hpp"
#include "validation.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>

namespace cb2 {

/// A key digest read from a cb3 footer before any verification. It may
/// be used to select a candidate key and for nothing else.
struct UnverifiedKeyDigest {
    std::array<uint8_t, 16> value{};
};

class CompactToken {
public:
    static constexpr std::string_view LOCAL_HEADER = "cb3.local.";
    static constexpr std::string_view PUBLIC_HEADER = "cb3.public.";
    static constexpr std::string_view KEY_DIGEST_DOMAIN = detail::KEY_DIGEST_DOMAIN;
    static constexpr std::size_t KEY_DIGEST_BYTES = detail::KEY_DIGEST_BYTES;
    static constexpr std::size_t NONCE_BYTES = detail::LOCAL_NONCE_BYTES;

    /// The footer a key id is bound into: BLAKE3(KEY_DIGEST_DOMAIN || id)
    /// cut to 16 bytes; empty for no id.
    [[nodiscard]] static std::string footer_for(const std::optional<std::string>& kid) {
        if (!kid) return {};
        std::string digest(KEY_DIGEST_BYTES, '\0');
        detail::domain_digest(detail::writable(digest), KEY_DIGEST_DOMAIN, *kid);
        return digest;
    }

    /// Reads the key digest from the footer of a cb3 token of either
    /// purpose without verifying anything. The token is bounded by
    /// max_token_bytes first.
    [[nodiscard]] static std::optional<UnverifiedKeyDigest>
    peek_key_digest(std::string_view token,
                    std::size_t max_token_bytes = ValidationRules::DEFAULT_MAX_TOKEN_BYTES) {
        if (token.size() > max_token_bytes) return std::nullopt;
        detail::Split s{};
        if (!detail::split_token(token, LOCAL_HEADER, true, s) && !detail::split_token(token, PUBLIC_HEADER, true, s))
            return std::nullopt;
        if (detail::b64::decoded_len(s.footer_len) != KEY_DIGEST_BYTES) return std::nullopt;
        UnverifiedKeyDigest d;
        std::size_t n = 0;
        if (!detail::b64::decode(d.value.data(), KEY_DIGEST_BYTES, s.footer, s.footer_len, n) ||
            n != KEY_DIGEST_BYTES)
            return std::nullopt;
        return d;
    }

    /// Seals claims as a cb3.local token. An implicit assertion that
    /// starts with ClaimTable::TABLE_DOMAIN is argument.
    [[nodiscard]] static Result<std::string>
    seal(const LocalKey& key, const Claims& claims, std::string_view implicit = {}) {
        return seal_with(key, claims, nullptr, implicit);
    }

    /// Seals claims as a cb3.local token under a claim table.
    [[nodiscard]] static Result<std::string>
    seal(const LocalKey& key, const Claims& claims, const ClaimTable& table, std::string_view implicit = {}) {
        return seal_with(key, claims, &table, implicit);
    }

#ifdef CB2_TEST_NONCE
    /// Test builds only: seal with a caller-chosen 32-byte nonce, to
    /// produce known-answer vectors.
    [[nodiscard]] static Result<std::string>
    seal_with_nonce_for_testing(const LocalKey& key, const Claims& claims, std::span<const uint8_t> nonce,
                                std::string_view implicit = {}) {
        if (nonce.size() != NONCE_BYTES) return Failure{Error::argument};
        return seal_with(key, claims, nullptr, implicit, nonce.data());
    }

    /// Test builds only: the same under a claim table.
    [[nodiscard]] static Result<std::string>
    seal_with_nonce_for_testing(const LocalKey& key, const Claims& claims, const ClaimTable& table,
                                std::span<const uint8_t> nonce, std::string_view implicit = {}) {
        if (nonce.size() != NONCE_BYTES) return Failure{Error::argument};
        return seal_with(key, claims, &table, implicit, nonce.data());
    }
#endif

    /// Opens a cb3.local token: rules and key checks, size limit,
    /// authentication, parsing, validation, in that order.
    [[nodiscard]] static Result<Claims>
    open(std::string_view token, const LocalKey& key, const ValidationRules& rules, std::string_view implicit = {}) {
        return open_with(token, key, rules, nullptr, implicit);
    }

    /// Opens a cb3.local token sealed under the same claim table; any
    /// other table, or none, is invalid.
    [[nodiscard]] static Result<Claims>
    open(std::string_view token, const LocalKey& key, const ValidationRules& rules, const ClaimTable& table,
         std::string_view implicit = {}) {
        return open_with(token, key, rules, &table, implicit);
    }

#ifdef CB2_HAS_PQ
    /// Signs claims as a cb3.public token. A kcb2.local cnf is argument,
    /// as in cb2.public.
    [[nodiscard]] static Result<std::string>
    sign(const SecretKey& key, const Claims& claims, std::string_view implicit = {}) {
        return sign_with(key, claims, nullptr, implicit);
    }

    /// Signs claims as a cb3.public token under a claim table.
    [[nodiscard]] static Result<std::string>
    sign(const SecretKey& key, const Claims& claims, const ClaimTable& table, std::string_view implicit = {}) {
        return sign_with(key, claims, &table, implicit);
    }

    /// Verifies a cb3.public token: rules and key checks, size limit,
    /// both signatures, parsing, validation, in that order.
    [[nodiscard]] static Result<Claims>
    verify(std::string_view token, const PublicKey& key, const ValidationRules& rules,
           std::string_view implicit = {}) {
        return verify_with(token, key, rules, nullptr, implicit);
    }

    /// Verifies a cb3.public token signed under the same claim table;
    /// any other table, or none, is invalid.
    [[nodiscard]] static Result<Claims>
    verify(std::string_view token, const PublicKey& key, const ValidationRules& rules, const ClaimTable& table,
           std::string_view implicit = {}) {
        return verify_with(token, key, rules, &table, implicit);
    }
#endif

private:
    /// The implicit assertion that is authenticated: the caller's, or with
    /// a table the one that binds it, which bound then holds. Nothing for
    /// an assertion without a table that could be taken for a bound one.
    [[nodiscard]] static std::optional<std::string_view>
    authenticated(const ClaimTable* table, std::string_view implicit, std::string& bound) {
        if (table != nullptr) return bound = table->bind(implicit);
        if (ClaimTable::reserved(implicit)) return std::nullopt;
        return implicit;
    }

    /// Encodes the claims and has protect(payload, assertion) make the
    /// token of them.
    template <class Key, class Protect>
    [[nodiscard]] static Result<std::string>
    issue(const Key& key, const Claims& claims, const ClaimTable* table, std::string_view implicit,
          detail::Payload payload, Protect&& protect) {
        const auto ready = detail::TokenChecks::issuable(claims, key.key_id(), payload);
        if (ready.is_err()) return Failure{ready.error()};
        return detail::contained([&]() -> Result<std::string> {
            std::string bound;
            const auto assertion = authenticated(table, implicit, bound);
            if (!assertion) return Failure{Error::argument};
            const auto msg = CompactClaims::encode_secure(claims, table);
            if (msg.is_err()) return Failure{msg.error()};
            return protect(bytes(msg.value()), bytes(*assertion));
        });
    }

    /// Has open(assertion) authenticate the token and checks its claims.
    template <class Key, class Open>
    [[nodiscard]] static Result<Claims>
    accept(std::string_view token, const Key& key, const ValidationRules& rules, const ClaimTable* table,
           std::string_view implicit, detail::Payload payload, Open&& open) {
        const auto ready = detail::TokenChecks::readable(token, key.key_id(), rules);
        if (ready.is_err()) return Failure{ready.error()};
        return detail::contained([&]() -> Result<Claims> {
            std::string bound;
            const auto assertion = authenticated(table, implicit, bound);
            if (!assertion) return Failure{Error::argument};
            const auto msg = open(bytes(*assertion));
            if (msg.is_err()) return Failure{msg.error()};
            return detail::TokenChecks::accepted(CompactClaims::decode(msg.value(), table), rules, token, payload);
        });
    }

    [[nodiscard]] static Result<std::string>
    seal_with(const LocalKey& key, const Claims& claims, const ClaimTable* table, std::string_view implicit,
              const uint8_t* nonce = nullptr) {
        return issue(key, claims, table, implicit, detail::Payload::secret,
                     [&](std::span<const uint8_t> msg, std::span<const uint8_t> assertion) {
                         return detail::LocalCore::seal_text(LOCAL_HEADER, detail::KeyAccess::local(key), msg,
                                                             key.compact_footer(), assertion, nonce);
                     });
    }

    [[nodiscard]] static Result<Claims>
    open_with(std::string_view token, const LocalKey& key, const ValidationRules& rules, const ClaimTable* table,
              std::string_view implicit) {
        return accept(token, key, rules, table, implicit, detail::Payload::secret,
                      [&](std::span<const uint8_t> assertion) {
                          return detail::LocalCore::open_text(LOCAL_HEADER, token, detail::KeyAccess::local(key),
                                                              key.compact_footer(), assertion);
                      });
    }

#ifdef CB2_HAS_PQ
    [[nodiscard]] static Result<std::string>
    sign_with(const SecretKey& key, const Claims& claims, const ClaimTable* table, std::string_view implicit) {
        return issue(key, claims, table, implicit, detail::Payload::readable,
                     [&](std::span<const uint8_t> msg, std::span<const uint8_t> assertion) {
                         return detail::PublicCore::sign(PUBLIC_HEADER, key, msg, key.compact_footer(), assertion);
                     });
    }

    [[nodiscard]] static Result<Claims>
    verify_with(std::string_view token, const PublicKey& key, const ValidationRules& rules, const ClaimTable* table,
                std::string_view implicit) {
        return accept(token, key, rules, table, implicit, detail::Payload::readable,
                      [&](std::span<const uint8_t> assertion) {
                          return detail::PublicCore::verify(PUBLIC_HEADER, token, key, key.compact_footer(), assertion,
                                                            rules.max_token_bytes());
                      });
    }
#endif
};

}
