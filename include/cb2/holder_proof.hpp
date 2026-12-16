#pragma once

/**
 * HolderProof: making and checking the proofs of sender-constrained tokens
 * (holder.hpp describes them). A token whose cnf claim names a client key,
 * or in a cb2.local token carries a proof key, is accepted only with a
 * proof that the presenter made under that key for this request and this
 * token.
 */

#include "claims.hpp"
#include "detail/key_id.hpp"
#include "detail/local_core.hpp"
#include "detail/public_core.hpp"
#include "detail/secure.hpp"
#include "holder.hpp"
#include "keys.hpp"
#include "result.hpp"
#include "rfc3339.hpp"
#include "validation.hpp"

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>

namespace cb2 {

namespace detail {
class TokenChecks;
}

/// Holder proofs: made by the client for one request and one access token
/// under the key the token's cnf claim binds, checked by the verifier under
/// that key. The local mode tags with the 32-byte proof key the issuer
/// wrote into cnf of a cb2.local access token (cb2.holder-local.); the
/// public mode signs with the client's key pair (cb2.holder-public.,
/// present only under CB2_HAS_PQ).
class HolderProof {
public:
    /// The claims a proof carries for a request made at now: jti, iat,
    /// exp = now + lifetime, htm, htu normalised, and nonce when the
    /// request has one. argument when the target does not normalise or
    /// an identifier breaks the policy.
    [[nodiscard]] static Result<Claims>
    claims_for(const HolderRequest& request, std::string_view jti, Seconds now,
               Seconds lifetime = Holder::DEFAULT_LIFETIME) {
        const auto target = Holder::normalize_target(request.target);
        if (!target || jti.empty()) return Failure{Error::argument};
        Claims c;
        c.jti = std::string(jti);
        c.iat = now;
        c.exp = now + (lifetime < 0 ? 0 : lifetime);
        if (!c.set("htm", request.method) || !c.set("htu", *target)) return Failure{Error::argument};
        if (request.nonce && !c.set("nonce", *request.nonce)) return Failure{Error::argument};
        if (!c.text_ok()) return Failure{Error::argument};
        return Result<Claims>::ok(std::move(c));
    }

    /// Binds claims of a cb2.local access token to a fresh proof key: the
    /// key is generated here, written into cnf as its kcb2.local string and
    /// returned for the client, which receives it with the token. argument
    /// when the claims already carry cnf.
    [[nodiscard]] static Result<LocalKey> bind_local(Claims& claims) {
        if (claims.cnf) return Failure{Error::argument};
        auto key = LocalKey::generate();
        if (key.is_err()) return key;
        claims.cnf = std::string(std::string_view(key.value().to_paserk()));
        return key;
    }

    /// A proof under the proof key of a local-mode access token: a
    /// cb2.holder-local. token of claims_for, whose footer binds the proof
    /// key's kcb2.lid and whose implicit assertion is the access token text.
    [[nodiscard]] static Result<std::string>
    make_local(const LocalKey& proof_key, const HolderRequest& request, std::string_view access_token,
               std::string_view jti, Seconds now, Seconds lifetime = Holder::DEFAULT_LIFETIME) {
        return seal_local(proof_key, request, access_token, jti, now, lifetime, nullptr);
    }

#ifdef CB2_TEST_NONCE
    /// Test builds only: make_local with a caller-chosen 32-byte nonce, to
    /// produce known-answer vectors.
    [[nodiscard]] static Result<std::string>
    make_local_with_nonce_for_testing(const LocalKey& proof_key, const HolderRequest& request,
                                      std::string_view access_token, std::string_view jti, Seconds now,
                                      Seconds lifetime, std::span<const uint8_t> nonce) {
        if (nonce.size() != detail::LOCAL_NONCE_BYTES) return Failure{Error::argument};
        return seal_local(proof_key, request, access_token, jti, now, lifetime, nonce.data());
    }
#endif

    /// Checks the proof the rules carry under the proof key for
    /// access_token: authentication (proof_invalid), parsing
    /// (proof_malformed), times (proof_expired), the request and nonce
    /// (proof_mismatch) and the proof replay check (proof_replayed), in
    /// that order. Returns the proof's claims.
    [[nodiscard]] static Result<Claims>
    check_local(const LocalKey& proof_key, std::string_view access_token, const ValidationRules& rules) {
        return check_local_key(detail::KeyAccess::local(proof_key), proof_key.paserk_id(), access_token, rules);
    }

#ifdef CB2_HAS_PQ
    /// A proof under the client's key for access_token: a cb2.holder-public.
    /// token of claims_for, whose footer binds the client key's kcb2.pid and
    /// whose implicit assertion is the access token text.
    [[nodiscard]] static Result<std::string>
    make(const SecretKey& client, const HolderRequest& request, std::string_view access_token,
         std::string_view jti, Seconds now, Seconds lifetime = Holder::DEFAULT_LIFETIME) {
        return made(request, jti, now, lifetime, [&](std::span<const uint8_t> payload) {
            const std::string footer = detail::kid_footer(client.public_key().paserk_id());
            return detail::PublicCore::sign(Holder::PUBLIC_HEADER, client, payload, detail::as_bytes(footer),
                                            detail::as_bytes(access_token));
        });
    }

    /// Checks the proof the rules carry under client for access_token,
    /// with the verdicts and in the order of check_local.
    [[nodiscard]] static Result<Claims>
    check(const PublicKey& client, std::string_view access_token, const ValidationRules& rules) {
        return checked(rules, [&](std::string_view proof) {
            const std::string footer = detail::kid_footer(client.paserk_id());
            return detail::PublicCore::verify(Holder::PUBLIC_HEADER, proof, client, detail::as_bytes(footer),
                                              detail::as_bytes(access_token), rules.max_token_bytes());
        });
    }
#endif

private:
    friend class detail::TokenChecks;

    /// check_local under the 32 key bytes at key whose kcb2.lid is id: the
    /// verifier's path, which reads the key out of cnf into wiped stack
    /// memory instead of building a LocalKey for every request.
    [[nodiscard]] static Result<Claims>
    check_local_key(const uint8_t* key, std::string_view id, std::string_view access_token,
                    const ValidationRules& rules) {
        return checked(rules, [&](std::string_view proof) {
            const std::string footer = detail::kid_footer(id);
            return detail::LocalCore::open_text(Holder::LOCAL_HEADER, proof, key, detail::as_bytes(footer),
                                                detail::as_bytes(access_token));
        });
    }

    [[nodiscard]] static Result<std::string>
    seal_local(const LocalKey& proof_key, const HolderRequest& request, std::string_view access_token,
               std::string_view jti, Seconds now, Seconds lifetime, const uint8_t* nonce) {
        return made(request, jti, now, lifetime, [&](std::span<const uint8_t> payload) {
            const std::string footer = detail::kid_footer(proof_key.paserk_id());
            return detail::LocalCore::seal_text(Holder::LOCAL_HEADER, detail::KeyAccess::local(proof_key), payload,
                                                detail::as_bytes(footer), detail::as_bytes(access_token), nonce);
        });
    }

    /// The claims of a proof as JSON, handed to issue to protect.
    template <class Issue>
    [[nodiscard]] static Result<std::string>
    made(const HolderRequest& request, std::string_view jti, Seconds now, Seconds lifetime, Issue&& issue) {
        return detail::contained([&]() -> Result<std::string> {
            const auto claims = claims_for(request, jti, now, lifetime);
            if (claims.is_err()) return Failure{claims.error()};
            return issue(detail::as_bytes(claims.value().to_secure_json()));
        });
    }

    /// The order both modes share: rules, request target, size limit,
    /// authentication by open (proof_invalid or internal), parsing, then
    /// the claims.
    template <class Open>
    [[nodiscard]] static Result<Claims> checked(const ValidationRules& rules, Open&& open) {
        if (!rules.complete()) return Failure{Error::rules_incomplete};
        if (!rules.holder_proof() || !rules.holder_request()) return Failure{Error::missing_proof};
        return detail::contained([&]() -> Result<Claims> {
            const auto target = Holder::normalize_target(rules.holder_request()->target);
            if (!target) return Failure{Error::argument};
            const std::string& proof = *rules.holder_proof();
            if (proof.size() > rules.max_token_bytes()) return Failure{Error::proof_invalid};
            const auto msg = open(proof);
            if (msg.is_err())
                return Failure{msg.error() == Error::internal ? Error::internal : Error::proof_invalid};
            return authentic(msg.value(), *target, rules);
        });
    }

    /// What follows the authentication of a proof's payload.
    [[nodiscard]] static Result<Claims>
    authentic(std::span<const uint8_t> payload, std::string_view target, const ValidationRules& rules) {
        auto claims = Claims::from_json(detail::as_text(payload));
        if (claims.is_err()) return Failure{Error::proof_malformed};
        const auto verdict = validate(claims.value(), target, rules);
        if (verdict.is_err()) return Failure{verdict.error()};
        return claims;
    }

    [[nodiscard]] static Result<void>
    validate(const Claims& c, std::string_view target, const ValidationRules& rules) {
        const auto htm = c.get("htm");
        const auto htu = c.get("htu");
        if (!c.jti || !c.iat || !c.exp || !htm || !htu) return Failure{Error::proof_malformed};
        const Seconds t = rules.now();
        const Seconds s = rules.clock_skew();
        const Seconds life = rules.proof_lifetime();
        if (*c.exp <= t - s || *c.iat > t + s || *c.exp - *c.iat > life || *c.exp > t + s + life)
            return Failure{Error::proof_expired};
        const HolderRequest& r = *rules.holder_request();
        if (!detail::ct_equal(*htm, r.method) || !detail::ct_equal(*htu, target)) return Failure{Error::proof_mismatch};
        if (r.nonce) {
            const auto nonce = c.get("nonce");
            if (!nonce || !detail::ct_equal(*nonce, *r.nonce)) return Failure{Error::proof_mismatch};
        }
        if (!rules.proof_replay_check()(*c.jti)) return Failure{Error::proof_replayed};
        return Result<void>::ok();
    }
};

}
