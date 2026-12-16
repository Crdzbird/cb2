#pragma once

/**
 * The text of a token around its construction:
 *
 *   header || base64url(raw body) [ || "." || base64url(footer) ]
 *
 * the lengths it has, taking it apart and putting it together. The local
 * and the public construction share all of it and differ in how many bytes
 * they add to the message, the parameter of TokenShape.
 */

#include "base64url.hpp"
#include "secure.hpp"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <string_view>

namespace cb2 {

/// Largest message, footer or implicit assertion any function accepts.
inline constexpr std::size_t MAX_INPUT_BYTES = std::size_t{1} << 26;

/// Longest token the allocating open and verify functions accept unless
/// the caller raises the limit: 1 MiB. Decided on the length alone, so a
/// flood of oversize garbage costs nothing but the comparison. The
/// caller-buffer functions have no such limit; there the caller sized the
/// buffer and has already paid.
inline constexpr std::size_t DEFAULT_RAW_MAX_TOKEN_BYTES = std::size_t{1} << 20;

namespace detail {

inline constexpr std::size_t MAX_HEADER_BYTES = 32;

/// Token text length for a header, a raw body and a footer.
[[nodiscard]] constexpr std::size_t
token_len_for(std::size_t header, std::size_t raw, std::size_t footer) noexcept {
    const std::size_t f = footer == 0 ? 0 : 1 + b64::encoded_len(footer);
    return header + b64::encoded_len(raw) + f;
}

/// The body and footer text of a token after its header. Fails when the
/// header differs, when a dot is followed by nothing, or when the presence
/// of a footer disagrees with expect_footer.
struct Split {
    const char* body = nullptr;
    std::size_t body_len = 0;
    const char* footer = nullptr;
    std::size_t footer_len = 0;
};

[[nodiscard]] inline bool split_token(std::string_view token, std::string_view header,
                                      bool expect_footer, Split& out) noexcept {
    if (token.size() <= header.size() ||
        std::memcmp(token.data(), header.data(), header.size()) != 0)
        return false;
    const char* rest = token.data() + header.size();
    const std::size_t rest_len = token.size() - header.size();
    const char* dot = static_cast<const char*>(std::memchr(rest, '.', rest_len));
    out.body = rest;
    out.body_len = dot ? static_cast<std::size_t>(dot - rest) : rest_len;
    out.footer = dot ? dot + 1 : nullptr;
    out.footer_len = dot ? rest_len - out.body_len - 1 : 0;
    if (dot != nullptr && out.footer_len == 0) return false;
    return (dot != nullptr) == expect_footer;
}

/// Decodes the footer text into work and compares it with expected in
/// constant time.
[[nodiscard]] inline bool footer_matches(uint8_t* work, std::size_t cap, const Split& s,
                                         std::span<const uint8_t> expected) noexcept {
    std::size_t flen = 0;
    if (s.footer != nullptr && !b64::decode(work, cap, s.footer, s.footer_len, flen)) return false;
    return ct_equal({work, flen}, expected);
}

/// Writes the token text: header, the base64url of raw (already placed at
/// the end of the body region) and the footer.
inline std::size_t finish_token(std::span<uint8_t> out, std::string_view header,
                                const uint8_t* raw, std::size_t raw_len,
                                std::span<const uint8_t> footer) noexcept {
    auto* text = reinterpret_cast<char*>(out.data());
    std::memcpy(text, header.data(), header.size());
    std::size_t pos = header.size() + b64::encode(text + header.size(), raw, raw_len);
    if (!footer.empty()) {
        text[pos++] = '.';
        pos += b64::encode(text + pos, footer.data(), footer.size());
    }
    return pos;
}

/// The lengths of the tokens of a construction whose raw body is Overhead
/// bytes longer than the message.
template <std::size_t Overhead>
class TokenShape {
public:
    /// Exact token length, or 0 when an input exceeds MAX_INPUT_BYTES.
    [[nodiscard]] static constexpr std::size_t
    token_len(std::string_view h, std::size_t msg, std::size_t footer) noexcept {
        if (msg > MAX_INPUT_BYTES || footer > MAX_INPUT_BYTES) return 0;
        return token_len_for(h.size(), Overhead + msg, footer);
    }

    [[nodiscard]] static constexpr std::size_t max_token_len(std::string_view h) noexcept {
        return token_len(h, MAX_INPUT_BYTES, MAX_INPUT_BYTES);
    }

    /// Bytes the decoded body and footer of a token of this length need; 0
    /// for a length no valid token has.
    [[nodiscard]] static constexpr std::size_t
    open_capacity(std::string_view h, std::size_t token_len) noexcept {
        if (token_len <= h.size() || token_len > max_token_len(h)) return 0;
        return (token_len - h.size()) * 3 / 4;
    }

    /// Where in out, which holds the token text, the raw body of raw_len
    /// bytes is put together before finish_token encodes it in place.
    [[nodiscard]] static uint8_t* raw_body(std::span<uint8_t> out, std::string_view h, std::size_t raw_len) noexcept {
        return out.data() + h.size() + b64::encoded_len(raw_len) - raw_len;
    }
};

}

}
