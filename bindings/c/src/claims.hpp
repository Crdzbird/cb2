#pragma once

/**
 * Claims tokens for the C ABI, whatever their format: claims JSON in and a
 * token out, or a token and rules JSON in and claims JSON out.
 */

#include "cb2_c.h"
#include "rules.hpp"
#include "support.hpp"

#include <cb2/cb2.hpp>

#include <cstddef>
#include <string_view>

namespace cb2_c {

[[nodiscard]] inline int give_claims(const cb2::Result<cb2::Claims>& r, char** out, std::size_t* out_len) {
    return r.is_err() ? code_of(r.error()) : give_text(r.value().to_secure_json(), out, out_len);
}

/// Parses claims JSON and has make(key, claims, implicit) issue a token.
template <class Handle, class Make>
[[nodiscard]] int issue(const Handle* key, std::string_view claims_json, std::string_view implicit, char** out_token,
                        std::size_t* out_len, Make&& make) noexcept {
    if constexpr (!Handle::available) return CB2_UNAVAILABLE;
    else return guarded([&]() -> int {
        if (any_null(key, out_token)) return CB2_ARGUMENT;
        const auto claims = cb2::Claims::from_json(claims_json);
        if (claims.is_err()) return CB2_ARGUMENT;
        return give_text(make(key->key, claims.value(), implicit), out_token, out_len);
    });
}

/// Reads rules JSON and has check(token, key, rules, implicit) accept the
/// token.
template <class Handle, class Check>
[[nodiscard]] int accept(const Handle* key, std::string_view token, std::string_view rules_json,
                         std::string_view implicit, const ReplayCallbacks& callbacks, char** out_claims,
                         std::size_t* out_len, Check&& check) noexcept {
    if constexpr (!Handle::available) return CB2_UNAVAILABLE;
    else return guarded([&]() -> int {
        if (any_null(key, out_claims)) return CB2_ARGUMENT;
        cb2::ValidationRules rules;
        const int code = RulesReader::read(rules_json, callbacks, rules);
        if (code != CB2_OK) return code;
        return give_claims(check(token, key->key, rules, implicit), out_claims, out_len);
    });
}

}
