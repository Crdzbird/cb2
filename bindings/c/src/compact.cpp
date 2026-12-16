/**
 * The C ABI's compact (cb3) claims tokens and claim tables. A function
 * without a table is the one with a table given none.
 */

#include "claims.hpp"

#include <utility>
#include <vector>

namespace cb2_c {
namespace {

template <class Handle>
[[nodiscard]] int compact_issue(const Handle* key, const cb2_claim_table* table, const char* claims_json,
                                std::size_t claims_len, const uint8_t* implicit, std::size_t implicit_len,
                                char** out_token, std::size_t* out_len) noexcept {
    return issue(key, text_of(claims_json, claims_len), implicit_of(implicit, implicit_len), out_token, out_len,
                 [table](const auto& k, const cb2::Claims& c, std::string_view i) {
                     using Compact = typename Api<decltype(k)>::CompactToken;
                     if constexpr (std::is_same_v<Handle, cb2_local_key>)
                         return table == nullptr ? Compact::seal(k, c, i) : Compact::seal(k, c, table->table, i);
                     else
                         return table == nullptr ? Compact::sign(k, c, i) : Compact::sign(k, c, table->table, i);
                 });
}

template <class Handle>
[[nodiscard]] int compact_accept(const Handle* key, const cb2_claim_table* table, std::string_view token,
                                 std::string_view rules_json, const uint8_t* implicit, std::size_t implicit_len,
                                 const ReplayCallbacks& callbacks, char** out_claims, std::size_t* out_len) noexcept {
    return accept(key, token, rules_json, implicit_of(implicit, implicit_len), callbacks, out_claims, out_len,
                  [table](std::string_view t, const auto& k, const cb2::ValidationRules& r, std::string_view i) {
                      using Compact = typename Api<decltype(k)>::CompactToken;
                      if constexpr (std::is_same_v<Handle, cb2_local_key>)
                          return table == nullptr ? Compact::open(t, k, r, i) : Compact::open(t, k, r, table->table, i);
                      else
                          return table == nullptr ? Compact::verify(t, k, r, i) : Compact::verify(t, k, r, table->table, i);
                  });
}

}
}

extern "C" {

int cb2_compact_seal(const cb2_local_key* key, const char* claims_json, size_t claims_len, const uint8_t* implicit,
                     size_t implicit_len, char** out_token, size_t* out_len) {
    return cb2_c::compact_issue(key, nullptr, claims_json, claims_len, implicit, implicit_len, out_token, out_len);
}

int cb2_compact_seal_with_table(const cb2_local_key* key, const cb2_claim_table* table, const char* claims_json,
                                size_t claims_len, const uint8_t* implicit, size_t implicit_len, char** out_token,
                                size_t* out_len) {
    return cb2_c::compact_issue(key, table, claims_json, claims_len, implicit, implicit_len, out_token, out_len);
}

int cb2_compact_sign(const cb2_secret_key* key, const char* claims_json, size_t claims_len, const uint8_t* implicit,
                     size_t implicit_len, char** out_token, size_t* out_len) {
    return cb2_c::compact_issue(key, nullptr, claims_json, claims_len, implicit, implicit_len, out_token, out_len);
}

int cb2_compact_sign_with_table(const cb2_secret_key* key, const cb2_claim_table* table, const char* claims_json,
                                size_t claims_len, const uint8_t* implicit, size_t implicit_len, char** out_token,
                                size_t* out_len) {
    return cb2_c::compact_issue(key, table, claims_json, claims_len, implicit, implicit_len, out_token, out_len);
}

int cb2_compact_open(const cb2_local_key* key, const char* token, size_t token_len, const char* rules_json,
                     size_t rules_len, const uint8_t* implicit, size_t implicit_len, cb2_replay_fn replay,
                     cb2_replay_fn proof_replay, void* user, char** out_claims, size_t* out_len) {
    return cb2_c::compact_accept(key, nullptr, cb2_c::text_of(token, token_len), cb2_c::text_of(rules_json, rules_len),
                                 implicit, implicit_len, {replay, proof_replay, user}, out_claims, out_len);
}

int cb2_compact_open_with_table(const cb2_local_key* key, const cb2_claim_table* table, const char* token,
                                size_t token_len, const char* rules_json, size_t rules_len, const uint8_t* implicit,
                                size_t implicit_len, cb2_replay_fn replay, cb2_replay_fn proof_replay, void* user,
                                char** out_claims, size_t* out_len) {
    return cb2_c::compact_accept(key, table, cb2_c::text_of(token, token_len), cb2_c::text_of(rules_json, rules_len),
                                 implicit, implicit_len, {replay, proof_replay, user}, out_claims, out_len);
}

int cb2_compact_verify(const cb2_public_key* key, const char* token, size_t token_len, const char* rules_json,
                       size_t rules_len, const uint8_t* implicit, size_t implicit_len, cb2_replay_fn replay,
                       cb2_replay_fn proof_replay, void* user, char** out_claims, size_t* out_len) {
    return cb2_c::compact_accept(key, nullptr, cb2_c::text_of(token, token_len), cb2_c::text_of(rules_json, rules_len),
                                 implicit, implicit_len, {replay, proof_replay, user}, out_claims, out_len);
}

int cb2_compact_verify_with_table(const cb2_public_key* key, const cb2_claim_table* table, const char* token,
                                  size_t token_len, const char* rules_json, size_t rules_len, const uint8_t* implicit,
                                  size_t implicit_len, cb2_replay_fn replay, cb2_replay_fn proof_replay, void* user,
                                  char** out_claims, size_t* out_len) {
    return cb2_c::compact_accept(key, table, cb2_c::text_of(token, token_len), cb2_c::text_of(rules_json, rules_len),
                                 implicit, implicit_len, {replay, proof_replay, user}, out_claims, out_len);
}

int cb2_compact_peek_key_digest(const char* token, size_t token_len, uint8_t** out_digest) {
    return cb2_c::guarded([&]() -> int {
        if (out_digest == nullptr) return CB2_ARGUMENT;
        const auto digest = cb2::CompactToken::peek_key_digest(cb2_c::text_of(token, token_len));
        if (digest) return cb2_c::give_digest(digest->value, out_digest);
        *out_digest = nullptr;
        return CB2_OK;
    });
}

int cb2_compact_key_digest(const char* id, size_t len, uint8_t** out_digest) {
    return cb2_c::guarded([&]() -> int {
        const std::string_view kid = cb2_c::text_of(id, len);
        if (out_digest == nullptr || !cb2::text::identifier_ok(kid)) return CB2_ARGUMENT;
        return cb2_c::give_digest(cb2::bytes(cb2::CompactToken::footer_for(std::string(kid))), out_digest);
    });
}

int cb2_claim_table_from_json(const char* entries_json, size_t len, cb2_claim_table** out) {
    return cb2_c::guarded([&]() -> int {
        if (out == nullptr) return CB2_ARGUMENT;
        cb2::json::Value root;
        if (!cb2::json::Reader::parse(cb2_c::text_of(entries_json, len), root) || root.kind != cb2::json::Value::Kind::array)
            return CB2_ARGUMENT;
        std::vector<std::string> entries;
        entries.reserve(root.items.size());
        for (auto& e : root.items) {
            if (!e.is_string()) return CB2_ARGUMENT;
            entries.push_back(std::move(e.text));
        }
        return cb2_c::give_handle(cb2::ClaimTable::make(std::move(entries)), out);
    });
}

int cb2_claim_table_digest(const cb2_claim_table* table, uint8_t** out_digest) {
    if (cb2_c::any_null(table, out_digest)) return CB2_ARGUMENT;
    return cb2_c::give_digest(table->table.digest(), out_digest);
}

void cb2_claim_table_free(cb2_claim_table* table) { delete table; }

}
