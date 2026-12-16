#pragma once

/**
 * ValidationRules: what a verifier requires of a token. The validator
 * requires exp unless the caller opts out explicitly, checks nbf and iat
 * against a clock with a configurable skew, binds issuer, audience and
 * subject when expected, and refuses tokens over a size limit before
 * looking at a single byte of them. A verifier must say which audience and
 * which issuer it accepts, or say explicitly that any will do; rules that
 * say neither are refused before the token is read, so a token minted for
 * one service is never accepted by another through silence. An optional
 * replay check receives the jti of every token that passed every other
 * rule and may refuse it.
 */

#include "claims.hpp"
#include "detail/secure.hpp"
#include "holder.hpp"
#include "result.hpp"
#include "rfc3339.hpp"
#include "text.hpp"

#include <chrono>
#include <cstddef>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace cb2 {

/// What a verifier requires of a token. exp is required unless
/// allow_missing_exp() is called; an expected audience and issuer are
/// required unless allow_any_audience() and allow_any_issuer() are
/// called, and rules that name neither are rules_incomplete before the
/// token is read; an expectation that breaks the identifier policy is
/// argument before the token is read, since it could never match; the
/// size limit is enforced before any parsing; a maximum lifetime, when
/// set, bounds how far ahead of now an accepted exp may lie; every
/// string comparison is constant time. A replay check, when installed,
/// runs after the bindings: it receives the jti of a token that passed
/// every other rule and returns true to accept it, so a denylist never
/// records a token that was refused for another reason. The holder proof
/// of a sender-constrained token is checked last of all, with the proof
/// and the request given by with_holder_proof and a proof replay check
/// that is required whenever a proof is given.
class ValidationRules {
public:
    static constexpr std::size_t DEFAULT_MAX_TOKEN_BYTES = 16384;

    /// Receives a jti; true accepts the token, false reports replayed.
    using ReplayCheck = std::function<bool(std::string_view jti)>;

    ValidationRules& allow_missing_exp() noexcept { require_exp_ = false; return *this; }
    /// Accepts tokens of any audience. Say so on purpose.
    ValidationRules& allow_any_audience() noexcept { require_audience_ = false; return *this; }
    /// Accepts tokens of any issuer. Say so on purpose.
    ValidationRules& allow_any_issuer() noexcept { require_issuer_ = false; return *this; }
    /// Installs the replay check; a token without a jti is then missing_jti.
    ValidationRules& with_replay_check(ReplayCheck check) { replay_ = std::move(check); return *this; }
    ValidationRules& with_clock_skew(Seconds s) noexcept { skew_ = s < 0 ? 0 : s; return *this; }
    ValidationRules& with_max_token_bytes(std::size_t n) noexcept { max_token_ = n; return *this; }
    /// Refuses a token whose exp is more than s seconds after now, so a
    /// long-lived token is worth no more than s seconds to whoever holds
    /// it, whatever the issuer wrote.
    ValidationRules& with_max_lifetime(Seconds s) noexcept { max_lifetime_ = s < 0 ? 0 : s; return *this; }
    ValidationRules& expect_issuer(std::string s) { issuer_ = std::move(s); return *this; }
    ValidationRules& expect_audience(std::string s) { audience_ = std::move(s); return *this; }
    ValidationRules& expect_subject(std::string s) { subject_ = std::move(s); return *this; }
    /// Fixes the clock, for tests and for callers with their own time source.
    ValidationRules& at(Seconds now) noexcept { now_ = now; return *this; }

    /// The holder proof presented with the request and the request it must
    /// name. A proof replay check must be installed as well.
    ValidationRules& with_holder_proof(std::string proof, HolderRequest request) {
        proof_ = std::move(proof);
        request_ = std::move(request);
        return *this;
    }
    /// The most a proof may live: exp at most this far after iat and after now.
    ValidationRules& with_proof_lifetime(Seconds s) noexcept { proof_lifetime_ = s < 0 ? 0 : s; return *this; }
    /// Receives a proof's jti; false reports proof_replayed. Required with a proof.
    ValidationRules& with_proof_replay_check(ReplayCheck check) { proof_replay_ = std::move(check); return *this; }
    /// Refuses a token that carries no cnf claim.
    ValidationRules& require_sender_constraint() noexcept { require_cnf_ = true; return *this; }
    /// Accepts a token that carries cnf without a proof. Say so on purpose.
    ValidationRules& ignore_sender_constraint() noexcept { ignore_cnf_ = true; return *this; }

    [[nodiscard]] bool require_exp() const noexcept { return require_exp_; }
    [[nodiscard]] bool require_audience() const noexcept { return require_audience_; }
    [[nodiscard]] bool require_issuer() const noexcept { return require_issuer_; }
    [[nodiscard]] bool has_replay_check() const noexcept { return static_cast<bool>(replay_); }
    [[nodiscard]] const std::optional<std::string>& holder_proof() const noexcept { return proof_; }
    [[nodiscard]] const std::optional<HolderRequest>& holder_request() const noexcept { return request_; }
    [[nodiscard]] Seconds proof_lifetime() const noexcept { return proof_lifetime_; }
    [[nodiscard]] const ReplayCheck& proof_replay_check() const noexcept { return proof_replay_; }
    [[nodiscard]] bool requires_sender_constraint() const noexcept { return require_cnf_; }
    [[nodiscard]] bool ignores_sender_constraint() const noexcept { return ignore_cnf_; }

    /// Whether the rules say what audience and issuer they accept, by
    /// expectation or by explicit allowance, carry a proof replay check
    /// whenever they carry a proof, and do not both require and ignore the
    /// sender constraint. Incomplete rules are refused before any token
    /// is read.
    [[nodiscard]] bool complete() const noexcept {
        return (audience_ || !require_audience_) && (issuer_ || !require_issuer_) &&
               (!proof_ || static_cast<bool>(proof_replay_)) && !(require_cnf_ && ignore_cnf_);
    }
    /// Whether every expected issuer, audience and subject satisfies the
    /// identifier policy the claims themselves must satisfy. One that
    /// breaks it could never match a claim and is refused as argument
    /// before any token is read.
    [[nodiscard]] bool expectations_ok() const noexcept {
        return (!issuer_ || text::identifier_ok(*issuer_)) &&
               (!audience_ || text::identifier_ok(*audience_)) &&
               (!subject_ || text::identifier_ok(*subject_));
    }
    [[nodiscard]] Seconds clock_skew() const noexcept { return skew_; }
    [[nodiscard]] std::size_t max_token_bytes() const noexcept { return max_token_; }
    [[nodiscard]] const std::optional<Seconds>& max_lifetime() const noexcept { return max_lifetime_; }
    [[nodiscard]] const std::optional<std::string>& issuer() const noexcept { return issuer_; }
    [[nodiscard]] const std::optional<std::string>& audience() const noexcept { return audience_; }
    [[nodiscard]] const std::optional<std::string>& subject() const noexcept { return subject_; }

    [[nodiscard]] Seconds now() const noexcept {
        if (now_) return *now_;
        return std::chrono::duration_cast<std::chrono::seconds>(
                   std::chrono::system_clock::now().time_since_epoch()).count();
    }

    /// Validates authenticated claims. Call only on claims that came out
    /// of Token::open or Token::verify, or that are otherwise trusted.
    [[nodiscard]] Result<void> check(const Claims& c) const noexcept {
        if (!complete()) return Failure{Error::rules_incomplete};
        if (!expectations_ok()) return Failure{Error::argument};
        const Seconds t = now();
        if (require_exp_ && !c.exp) return Failure{Error::missing_exp};
        if (c.exp && *c.exp <= t - skew_) return Failure{Error::expired};
        if (c.nbf && *c.nbf > t + skew_) return Failure{Error::not_yet_valid};
        if (c.iat && *c.iat > t + skew_) return Failure{Error::issued_in_future};
        if (max_lifetime_ && c.exp && *c.exp > t + *max_lifetime_) return Failure{Error::lifetime_exceeded};
        if (!matches(issuer_, c.iss)) return Failure{Error::issuer_mismatch};
        if (!matches(audience_, c.aud)) return Failure{Error::audience_mismatch};
        if (!matches(subject_, c.sub)) return Failure{Error::subject_mismatch};
        if (!replay_) return Result<void>::ok();
        if (!c.jti) return Failure{Error::missing_jti};
        return detail::contained([&]() -> Result<void> {
            if (!replay_(*c.jti)) return Failure{Error::replayed};
            return Result<void>::ok();
        });
    }

private:
    [[nodiscard]] static bool matches(const std::optional<std::string>& expected,
                                      const std::optional<std::string>& actual) noexcept {
        return !expected || (actual && detail::ct_equal(*actual, *expected));
    }

    bool require_exp_ = true;
    bool require_audience_ = true;
    bool require_issuer_ = true;
    ReplayCheck replay_;
    Seconds skew_ = 0;
    std::size_t max_token_ = DEFAULT_MAX_TOKEN_BYTES;
    std::optional<Seconds> max_lifetime_;
    std::optional<std::string> proof_;
    std::optional<HolderRequest> request_;
    Seconds proof_lifetime_ = Holder::DEFAULT_LIFETIME;
    ReplayCheck proof_replay_;
    bool require_cnf_ = false;
    bool ignore_cnf_ = false;
    std::optional<std::string> issuer_;
    std::optional<std::string> audience_;
    std::optional<std::string> subject_;
    std::optional<Seconds> now_;
};

}
