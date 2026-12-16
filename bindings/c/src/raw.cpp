/**
 * The C ABI's raw tokens: bytes sealed, opened, signed and verified with no
 * claims in between. What can be written straight into the result is.
 */

#include "support.hpp"

namespace cb2_c {
namespace {

/// Makes a token of exactly len bytes with make(out, out_len), which writes
/// it into the malloc'd result; a len of 0 is an input over the limits.
template <class Make>
[[nodiscard]] int make_token(std::size_t len, char** out_token, std::size_t* out_len, Make&& make) noexcept {
    if (out_token == nullptr || len == 0) return CB2_ARGUMENT;
    Buffer token(len);
    if (token.failed()) return CB2_INTERNAL;
    std::size_t n = 0;
    const cb2::Status s = make(std::span<uint8_t>(token.bytes(), len), n);
    if (s != cb2::Status::ok) return code_of(cb2::to_error(s));
    *out_token = token.release(n);
    if (out_len != nullptr) *out_len = n;
    return CB2_OK;
}

[[nodiscard]] constexpr std::size_t limit_of(std::size_t max_token_bytes) noexcept {
    return max_token_bytes == 0 ? cb2::DEFAULT_RAW_MAX_TOKEN_BYTES : max_token_bytes;
}

template <class Secret>
[[nodiscard]] int raw_sign(const Secret* key, std::span<const uint8_t> msg, std::span<const uint8_t> footer,
                           std::span<const uint8_t> implicit, char** out_token, std::size_t* out_len) noexcept {
    if constexpr (!Secret::available) return CB2_UNAVAILABLE;
    else {
        if (key == nullptr) return CB2_ARGUMENT;
        return make_token(Secret::Raw::token_len(msg.size(), footer.size()), out_token, out_len,
                          [&](std::span<uint8_t> out, std::size_t& n) {
                              return Secret::Raw::sign_into(out, n, key->key, msg, footer, implicit);
                          });
    }
}

template <class Public>
[[nodiscard]] int raw_verify(const Public* key, std::string_view token, std::span<const uint8_t> footer,
                             std::span<const uint8_t> implicit, std::size_t max_token_bytes, uint8_t** out_msg,
                             std::size_t* out_len) noexcept {
    if constexpr (!Public::available) return CB2_UNAVAILABLE;
    else return guarded([&]() -> int {
        if (any_null(key, out_msg, out_len)) return CB2_ARGUMENT;
        const auto r = Public::Raw::verify(token, key->key, footer, implicit, limit_of(max_token_bytes));
        return r.is_err() ? code_of(r.error()) : give_bytes(r.value(), out_msg, out_len);
    });
}

}
}

extern "C" {

int cb2_local_seal(const cb2_local_key* key, const uint8_t* msg, size_t msg_len, const uint8_t* footer, size_t footer_len,
                   const uint8_t* implicit, size_t implicit_len, char** out_token, size_t* out_len) {
    if (key == nullptr) return CB2_ARGUMENT;
    const auto m = cb2_c::bytes_of(msg, msg_len);
    const auto f = cb2_c::bytes_of(footer, footer_len);
    return cb2_c::make_token(cb2::Local::token_len(m.size(), f.size()), out_token, out_len,
                             [&](std::span<uint8_t> out, std::size_t& n) {
                                 return cb2::Local::seal_into(out, n, key->key, m, f, cb2_c::bytes_of(implicit, implicit_len));
                             });
}

int cb2_local_open(const cb2_local_key* key, const char* token, size_t token_len, const uint8_t* footer, size_t footer_len,
                   const uint8_t* implicit, size_t implicit_len, size_t max_token_bytes, uint8_t** out_msg, size_t* out_len) {
    if (cb2_c::any_null(key, out_msg, out_len)) return CB2_ARGUMENT;
    const auto text = cb2_c::text_of(token, token_len);
    if (text.size() > cb2_c::limit_of(max_token_bytes)) return CB2_TOO_LARGE;
    const std::size_t capacity = cb2::Local::open_capacity(text.size());
    if (capacity == 0) return CB2_INVALID;
    cb2_c::Buffer msg(capacity);
    if (msg.failed()) return CB2_INTERNAL;
    std::size_t n = 0;
    const cb2::Status s = cb2::Local::open_into({msg.bytes(), capacity}, n, text, key->key,
                                                cb2_c::bytes_of(footer, footer_len), cb2_c::bytes_of(implicit, implicit_len));
    if (s != cb2::Status::ok) return cb2_c::code_of(cb2::to_error(s));
    *out_msg = reinterpret_cast<uint8_t*>(msg.release(n));
    *out_len = n;
    return CB2_OK;
}

int cb2_public_sign(const cb2_secret_key* key, const uint8_t* msg, size_t msg_len, const uint8_t* footer, size_t footer_len,
                    const uint8_t* implicit, size_t implicit_len, char** out_token, size_t* out_len) {
    return cb2_c::raw_sign(key, cb2_c::bytes_of(msg, msg_len), cb2_c::bytes_of(footer, footer_len),
                           cb2_c::bytes_of(implicit, implicit_len), out_token, out_len);
}

int cb2_public_verify(const cb2_public_key* key, const char* token, size_t token_len, const uint8_t* footer, size_t footer_len,
                      const uint8_t* implicit, size_t implicit_len, size_t max_token_bytes, uint8_t** out_msg, size_t* out_len) {
    return cb2_c::raw_verify(key, cb2_c::text_of(token, token_len), cb2_c::bytes_of(footer, footer_len),
                             cb2_c::bytes_of(implicit, implicit_len), max_token_bytes, out_msg, out_len);
}

}
