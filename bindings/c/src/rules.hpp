#pragma once

/**
 * The rules JSON of cb2_c.h, read into cb2::ValidationRules.
 *
 * The reading is strict because a rule is a check: a name this file does
 * not know, a value of the wrong type or a number that is not a whole
 * number in range fails the call with CB2_ARGUMENT, and a replay check the
 * rules ask for but the caller does not supply is CB2_RULES_INCOMPLETE. No
 * mistake in the rules can turn a check off in silence.
 */

#include "cb2_c.h"

#include <cb2/cb2.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cb2_c {

/// The caller's replay callbacks and the pointer they get back.
struct ReplayCallbacks {
    cb2_replay_fn token = nullptr;
    cb2_replay_fn proof = nullptr;
    void* user = nullptr;
};

class RulesReader {
public:
    /// Reads json into rules and installs the replay checks: CB2_OK,
    /// CB2_ARGUMENT or CB2_RULES_INCOMPLETE. Empty text is no rules at all.
    [[nodiscard]] static int read(std::string_view json, const ReplayCallbacks& callbacks, cb2::ValidationRules& rules) {
        if (json.empty()) return CB2_OK;
        Value root;
        if (!cb2::json::Reader::parse(json, root) || !root.is_object()) return CB2_ARGUMENT;
        RulesReader reader(rules);
        for (auto& [name, value] : root.members)
            if (!reader.member(name, value)) return CB2_ARGUMENT;
        return reader.finish(callbacks);
    }

private:
    using Value = cb2::json::Value;
    using Kind = Value::Kind;
    using Ids = std::vector<std::string>;

    /// 0000-01-01 and 9999-12-31, the instants a time claim can name, as
    /// Unix seconds. A clock in milliseconds falls outside and is refused.
    static constexpr int64_t MIN_TIME = cb2::CompactClaims::MIN_TIME;
    static constexpr int64_t MAX_TIME = cb2::CompactClaims::MAX_TIME;
    static constexpr int64_t MAX_BYTES = int64_t{1} << 30;

    explicit RulesReader(cb2::ValidationRules& rules) noexcept : rules_(rules) {}

    [[nodiscard]] bool member(std::string_view name, Value& v) {
        int64_t n = 0;
        bool on = false;
        if (name == "now") return number(v, MIN_TIME, MAX_TIME, n) && set(rules_.at(n));
        if (name == "clock_skew") return number(v, 0, MAX_TIME, n) && set(rules_.with_clock_skew(n));
        if (name == "max_lifetime") return number(v, 0, MAX_TIME, n) && set(rules_.with_max_lifetime(n));
        if (name == "proof_lifetime") return number(v, 0, MAX_TIME, n) && set(rules_.with_proof_lifetime(n));
        if (name == "max_token_bytes") {
            if (!number(v, 0, MAX_BYTES, n)) return false;
            return n == 0 || set(rules_.with_max_token_bytes(static_cast<std::size_t>(n)));
        }
        if (name == "require_exp") return flag(v, on) && (on || set(rules_.allow_missing_exp()));
        if (name == "allow_any_audience") return flag(v, on) && (!on || set(rules_.allow_any_audience()));
        if (name == "allow_any_issuer") return flag(v, on) && (!on || set(rules_.allow_any_issuer()));
        if (name == "require_cnf") return flag(v, on) && (!on || set(rules_.require_sender_constraint()));
        if (name == "ignore_cnf") return flag(v, on) && (!on || set(rules_.ignore_sender_constraint()));
        if (name == "replay") return flag(v, want_replay_);
        if (name == "issuer") return v.is_string() && set(rules_.expect_issuer(std::move(v.text)));
        if (name == "audience") return v.is_string() && set(rules_.expect_audience(std::move(v.text)));
        if (name == "subject") return v.is_string() && set(rules_.expect_subject(std::move(v.text)));
        if (name == "proof") return text(v, proof_);
        if (name == "request") return request(v);
        if (name == "seen_jti") return ids(v, seen_);
        if (name == "proof_seen_jti") return ids(v, proof_seen_);
        return false;
    }

    /// Installs what needs the whole object: the holder proof and the
    /// replay checks, where a list of ids takes precedence over a callback.
    /// A proof without any proof replay check is left for the library to
    /// refuse as incomplete.
    [[nodiscard]] int finish(const ReplayCallbacks& callbacks) {
        if (seen_) rules_.with_replay_check(listed(std::move(*seen_)));
        if (want_replay_ && !rules_.has_replay_check()) {
            if (callbacks.token == nullptr) return CB2_RULES_INCOMPLETE;
            rules_.with_replay_check(called(callbacks.token, callbacks.user));
        }
        if (!proof_) return CB2_OK;
        rules_.with_holder_proof(std::move(*proof_), std::move(request_));
        if (proof_seen_) {
            rules_.with_proof_replay_check(listed(std::move(*proof_seen_)));
            return CB2_OK;
        }
        if (callbacks.proof != nullptr) rules_.with_proof_replay_check(called(callbacks.proof, callbacks.user));
        return CB2_OK;
    }

    [[nodiscard]] bool request(Value& v) {
        if (!v.is_object()) return false;
        for (auto& [name, value] : v.members) {
            if (!value.is_string()) return false;
            if (name == "htm") { request_.method = std::move(value.text); continue; }
            if (name == "htu") { request_.target = std::move(value.text); continue; }
            if (name == "nonce") { request_.nonce = std::move(value.text); continue; }
            return false;
        }
        return true;
    }

    /// Lets a rules setter end a chain of conditions.
    static bool set(const cb2::ValidationRules&) noexcept { return true; }

    [[nodiscard]] static bool number(const Value& v, int64_t min, int64_t max, int64_t& out) noexcept {
        return v.kind == Kind::number && cb2::cbor::canonical_int(v.text, out) && out >= min && out <= max;
    }

    [[nodiscard]] static bool flag(const Value& v, bool& out) noexcept {
        out = v.b;
        return v.kind == Kind::boolean;
    }

    [[nodiscard]] static bool text(Value& v, std::optional<std::string>& out) {
        if (!v.is_string()) return false;
        out = std::move(v.text);
        return true;
    }

    [[nodiscard]] static bool ids(Value& v, std::optional<Ids>& out) {
        if (v.kind != Kind::array) return false;
        Ids list;
        list.reserve(v.items.size());
        for (auto& item : v.items) {
            if (!item.is_string()) return false;
            list.push_back(std::move(item.text));
        }
        out = std::move(list);
        return true;
    }

    [[nodiscard]] static cb2::ValidationRules::ReplayCheck listed(Ids ids) {
        return [ids = std::move(ids)](std::string_view jti) {
            return std::find(ids.begin(), ids.end(), jti) == ids.end();
        };
    }

    [[nodiscard]] static cb2::ValidationRules::ReplayCheck called(cb2_replay_fn check, void* user) {
        return [check, user](std::string_view jti) { return check(user, jti.data(), jti.size()) == 1; };
    }

    cb2::ValidationRules& rules_;
    bool want_replay_ = false;
    std::optional<Ids> seen_;
    std::optional<Ids> proof_seen_;
    std::optional<std::string> proof_;
    cb2::HolderRequest request_;
};

}
