#pragma once

/**
 * The checks around the construction that every claims token shares, cb2
 * and cb3, local and public: before it is made, before it is read, and
 * once its claims are known to be authentic.
 */

#include "../claims.hpp"
#include "../holder.hpp"
#include "../holder_proof.hpp"
#include "../keys.hpp"
#include "../result.hpp"
#include "../text.hpp"
#include "../validation.hpp"
#include "paserk.hpp"
#include "secure.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace cb2::detail {

/// Who can read the payload of a token: the holders of the key, or anyone.
enum class Payload : uint8_t { secret, readable };

class TokenChecks {
public:
    /// Whether a key id, if any, satisfies the identifier policy.
    [[nodiscard]] static bool key_id_ok(const std::optional<std::string>& kid) noexcept {
        return !kid || text::identifier_ok(*kid);
    }

    /// Before a token is made. A kcb2.local cnf in a payload anyone can
    /// read is argument: the proof key would bind nothing.
    [[nodiscard]] static Result<void>
    issuable(const Claims& claims, const std::optional<std::string>& kid, Payload payload) noexcept {
        if (!claims.text_ok() || !key_id_ok(kid)) return Failure{Error::argument};
        if (payload == Payload::readable && claims.cnf && claims.cnf->starts_with(Holder::CNF_LOCAL_PREFIX))
            return Failure{Error::argument};
        return Result<void>::ok();
    }

    /// Before a token is read: the rules, the key and the size limit.
    [[nodiscard]] static Result<void>
    readable(std::string_view token, const std::optional<std::string>& kid, const ValidationRules& rules) noexcept {
        if (!rules.complete()) return Failure{Error::rules_incomplete};
        if (!key_id_ok(kid) || !rules.expectations_ok()) return Failure{Error::argument};
        if (token.size() > rules.max_token_bytes()) return Failure{Error::too_large};
        return Result<void>::ok();
    }

    /// Once an authenticated payload is parsed: the claims if they parsed,
    /// pass the rules and then the sender constraint.
    [[nodiscard]] static Result<Claims>
    accepted(Result<Claims> claims, const ValidationRules& rules, std::string_view token, Payload payload) {
        if (claims.is_err()) return claims;
        const auto verdict = rules.check(claims.value());
        if (verdict.is_err()) return Failure{verdict.error()};
        const auto holder = sender(claims.value(), rules, token, payload);
        if (holder.is_err()) return Failure{holder.error()};
        return claims;
    }

private:
    /// The sender constraint. Nothing when the rules ignore it; a bearer
    /// token when cnf is absent and not required; otherwise the proof is
    /// checked under the key cnf carries: a kcb2.local proof key in a local
    /// token, a kcb2.public client key in either purpose.
    [[nodiscard]] static Result<void>
    sender(const Claims& c, const ValidationRules& rules, std::string_view token, Payload payload) {
        if (rules.ignores_sender_constraint()) return Result<void>::ok();
        if (!c.cnf) {
            if (rules.requires_sender_constraint()) return Failure{Error::missing_cnf};
            return Result<void>::ok();
        }
        if (!rules.holder_proof()) return Failure{Error::missing_proof};
        const auto proof = proven(*c.cnf, rules, token, payload);
        if (proof.is_err()) return Failure{proof.error()};
        return Result<void>::ok();
    }

    [[nodiscard]] static Result<Claims>
    proven(const std::string& cnf, const ValidationRules& rules, std::string_view token, Payload payload) {
        if (cnf.starts_with(Holder::CNF_LOCAL_PREFIX)) {
            SecureArray<LocalKey::BYTES> key;
            if (payload == Payload::readable || !paserk_decode(LocalKey::PASERK_HEADER, cnf, key.v, LocalKey::BYTES) ||
                constant_bytes(key.v, LocalKey::BYTES))
                return Failure{Error::claims_malformed};
            return HolderProof::check_local_key(key.v, paserk_id(LocalKey::ID_HEADER, cnf), token, rules);
        }
        if (!cnf.starts_with(Holder::CNF_PUBLIC_PREFIX)) return Failure{Error::claims_malformed};
#ifdef CB2_HAS_PQ
        const auto client = PublicKey::from_paserk(cnf);
        if (client.is_err()) return Failure{Error::claims_malformed};
        return HolderProof::check(client.value(), token, rules);
#else
        return Failure{Error::unavailable};
#endif
    }
};

}
