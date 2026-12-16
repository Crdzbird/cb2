/**
 * The C ABI's cb2 claims tokens.
 */

#include "claims.hpp"

namespace {

constexpr auto token_seal = [](const auto& key, const auto&... rest) {
    return cb2_c::Api<decltype(key)>::Token::seal(key, rest...);
};
constexpr auto token_sign = [](const auto& key, const auto&... rest) {
    return cb2_c::Api<decltype(key)>::Token::sign(key, rest...);
};
constexpr auto token_open = [](std::string_view token, const auto& key, const auto&... rest) {
    return cb2_c::Api<decltype(key)>::Token::open(token, key, rest...);
};
constexpr auto token_verify = [](std::string_view token, const auto& key, const auto&... rest) {
    return cb2_c::Api<decltype(key)>::Token::verify(token, key, rest...);
};

}

extern "C" {

int cb2_token_seal(const cb2_local_key* key, const char* claims_json, size_t claims_len, const uint8_t* implicit, size_t implicit_len,
                   char** out_token, size_t* out_len) {
    return cb2_c::issue(key, cb2_c::text_of(claims_json, claims_len), cb2_c::implicit_of(implicit, implicit_len), out_token, out_len,
                        token_seal);
}

int cb2_token_sign(const cb2_secret_key* key, const char* claims_json, size_t claims_len, const uint8_t* implicit, size_t implicit_len,
                   char** out_token, size_t* out_len) {
    return cb2_c::issue(key, cb2_c::text_of(claims_json, claims_len), cb2_c::implicit_of(implicit, implicit_len), out_token, out_len,
                        token_sign);
}

int cb2_token_open(const cb2_local_key* key, const char* token, size_t token_len, const char* rules_json, size_t rules_len,
                   const uint8_t* implicit, size_t implicit_len, cb2_replay_fn replay, cb2_replay_fn proof_replay, void* user,
                   char** out_claims, size_t* out_len) {
    return cb2_c::accept(key, cb2_c::text_of(token, token_len), cb2_c::text_of(rules_json, rules_len),
                         cb2_c::implicit_of(implicit, implicit_len), {replay, proof_replay, user}, out_claims, out_len, token_open);
}

int cb2_token_verify(const cb2_public_key* key, const char* token, size_t token_len, const char* rules_json, size_t rules_len,
                     const uint8_t* implicit, size_t implicit_len, cb2_replay_fn replay, cb2_replay_fn proof_replay, void* user,
                     char** out_claims, size_t* out_len) {
    return cb2_c::accept(key, cb2_c::text_of(token, token_len), cb2_c::text_of(rules_json, rules_len),
                         cb2_c::implicit_of(implicit, implicit_len), {replay, proof_replay, user}, out_claims, out_len, token_verify);
}

int cb2_peek_key_id(const char* token, size_t token_len, char** out_id) {
    return cb2_c::guarded([&]() -> int {
        if (out_id == nullptr) return CB2_ARGUMENT;
        const auto kid = cb2::Token::peek_key_id(cb2_c::text_of(token, token_len));
        *out_id = kid ? cb2_c::dup_text(kid->value) : nullptr;
        return CB2_OK;
    });
}

}
