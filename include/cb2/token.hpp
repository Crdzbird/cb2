#pragma once

/**
 * Token: claims tokens of the cb2.local and cb2.public purposes. It
 * composes the key types, the claims and the constructions: it binds the
 * key id into the footer as {"kid":"..."}, authenticates before it parses,
 * and only then validates. There is no function that returns claims from a
 * token that has not been authenticated; peek_key_id returns an
 * UnverifiedKeyId whose name says what it is.
 *
 * A token whose cnf claim names a client key, or in a cb2.local token
 * carries a proof key, is sender-constrained: after every other rule it
 * is accepted only with a holder proof (HolderProof, holder_proof.hpp)
 * that the presenter made under that key for this request and this token.
 * A verifier that does not check proofs must say so with
 * ignore_sender_constraint(); by default such a token without a proof is
 * missing_proof.
 */

#include "claims.hpp"
#include "detail/base64url.hpp"
#include "detail/key_id.hpp"
#include "detail/secure.hpp"
#include "detail/token_checks.hpp"
#include "detail/token_text.hpp"
#include "holder.hpp"
#include "json.hpp"
#include "keys.hpp"
#include "local.hpp"
#include "public.hpp"
#include "result.hpp"
#include "text.hpp"
#include "validation.hpp"

#include <algorithm>
#include <cstddef>
#include <iterator>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace cb2 {

/// A key id read from a token footer before any verification. It may be
/// used to select a candidate key and for nothing else.
struct UnverifiedKeyId {
    std::string value;
};

class Token {
public:
    /// The footer a key id is bound into: {"kid":"..."}; empty for none.
    [[nodiscard]] static std::string footer_for(const std::optional<std::string>& kid) {
        return kid ? detail::kid_footer(*kid) : std::string();
    }

    /// The largest footer peek_key_id reads, so that an unverified token
    /// cannot buy more work than choosing a key is worth.
    static constexpr std::size_t MAX_PEEKED_FOOTER_BYTES = 1024;

    /// Reads the kid from the footer of a token of either purpose, or of a
    /// holder proof, without verifying anything. The token is bounded by
    /// max_token_bytes first and its footer by MAX_PEEKED_FOOTER_BYTES.
    [[nodiscard]] static std::optional<UnverifiedKeyId>
    peek_key_id(std::string_view token, std::size_t max_token_bytes = ValidationRules::DEFAULT_MAX_TOKEN_BYTES) {
        if (token.size() > max_token_bytes) return std::nullopt;
        static constexpr std::string_view HEADERS[] = {Local::HEADER, "cb2.public.", Holder::PUBLIC_HEADER,
                                                       Holder::LOCAL_HEADER};
        detail::Split s{};
        if (std::none_of(std::begin(HEADERS), std::end(HEADERS),
                         [&](std::string_view h) { return detail::split_token(token, h, true, s); }))
            return std::nullopt;
        const std::size_t need = detail::b64::decoded_len(s.footer_len);
        if (need > MAX_PEEKED_FOOTER_BYTES) return std::nullopt;
        std::string footer(need, '\0');
        std::size_t n = 0;
        json::Value v;
        if (!detail::b64::decode(detail::writable(footer).data(), need, s.footer, s.footer_len, n) ||
            !json::Reader::parse(footer, v) || !v.is_object())
            return std::nullopt;
        const json::Value* kid = v.get("kid");
        if (kid == nullptr || !kid->is_string() || !text::identifier_ok(kid->text)) return std::nullopt;
        return UnverifiedKeyId{kid->text};
    }

    /// Whether a key id, if any, satisfies the identifier policy.
    [[nodiscard]] static bool key_id_ok(const std::optional<std::string>& kid) noexcept {
        return detail::TokenChecks::key_id_ok(kid);
    }

    /// Seals claims as a cb2.local token; the key id, if any, goes into
    /// the footer.
    [[nodiscard]] static Result<std::string>
    seal(const LocalKey& key, const Claims& claims, std::string_view implicit = {}) {
        const auto ready = detail::TokenChecks::issuable(claims, key.key_id(), detail::Payload::secret);
        if (ready.is_err()) return Failure{ready.error()};
        return detail::contained([&] {
            return Local::seal(key, bytes(claims.to_secure_json()), bytes(key.footer()), bytes(implicit));
        });
    }

    /// Opens a cb2.local token: rules and key checks, size limit,
    /// authentication, parsing, validation, in that order.
    [[nodiscard]] static Result<Claims>
    open(std::string_view token, const LocalKey& key, const ValidationRules& rules,
         std::string_view implicit = {}) {
        return accept(token, key, rules, detail::Payload::secret, [&] {
            return Local::open(token, key, bytes(key.footer()), bytes(implicit), rules.max_token_bytes());
        });
    }

#ifdef CB2_HAS_PQ
    /// Signs claims as a cb2.public token; the key id, if any, goes into
    /// the footer. A kcb2.local cnf is argument: a proof key in a payload
    /// anyone can read would bind nothing.
    [[nodiscard]] static Result<std::string>
    sign(const SecretKey& key, const Claims& claims, std::string_view implicit = {}) {
        const auto ready = detail::TokenChecks::issuable(claims, key.key_id(), detail::Payload::readable);
        if (ready.is_err()) return Failure{ready.error()};
        return detail::contained([&] {
            return Public::sign(key, bytes(claims.to_secure_json()), bytes(key.footer()), bytes(implicit));
        });
    }

    /// Verifies a cb2.public token: rules and key checks, size limit,
    /// signature, parsing, validation, in that order.
    [[nodiscard]] static Result<Claims>
    verify(std::string_view token, const PublicKey& key, const ValidationRules& rules,
           std::string_view implicit = {}) {
        return accept(token, key, rules, detail::Payload::readable, [&] {
            return Public::verify(token, key, bytes(key.footer()), bytes(implicit), rules.max_token_bytes());
        });
    }
#endif

private:
    template <class Key, class Open>
    [[nodiscard]] static Result<Claims>
    accept(std::string_view token, const Key& key, const ValidationRules& rules, detail::Payload payload, Open&& open) {
        const auto ready = detail::TokenChecks::readable(token, key.key_id(), rules);
        if (ready.is_err()) return Failure{ready.error()};
        return detail::contained([&]() -> Result<Claims> {
            const auto msg = open();
            if (msg.is_err()) return Failure{msg.error()};
            return detail::TokenChecks::accepted(Claims::from_json(detail::as_text(msg.value())), rules, token, payload);
        });
    }
};

}
