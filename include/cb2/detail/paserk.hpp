#pragma once

/**
 * PASERK text: header || base64url(bytes), and the id of such a text,
 * id-header || base64url(BLAKE3(id-header || text)[0..33]).
 */

#include "base64url.hpp"
#include "blake3.hpp"
#include "secure.hpp"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <string>
#include <string_view>

namespace cb2::detail {

inline constexpr std::size_t PASERK_ID_BYTES = 33;

template <class Str>
[[nodiscard]] Str paserk_encode(std::string_view header, std::span<const uint8_t> bytes) {
    Str s(header.size() + b64::encoded_len(bytes.size()), '\0');
    std::memcpy(s.data(), header.data(), header.size());
    b64::encode(s.data() + header.size(), bytes.data(), bytes.size());
    return s;
}

[[nodiscard]] inline bool paserk_decode(std::string_view header, std::string_view text,
                                        uint8_t* out, std::size_t want) noexcept {
    if (text.size() != header.size() + b64::encoded_len(want) ||
        std::memcmp(text.data(), header.data(), header.size()) != 0)
        return false;
    std::size_t n = 0;
    return b64::decode(out, want, text.data() + header.size(), text.size() - header.size(), n) &&
           n == want;
}

[[nodiscard]] inline std::string paserk_id(std::string_view id_header, std::string_view paserk) {
    uint8_t digest[PASERK_ID_BYTES];
    domain_digest(digest, id_header, paserk);
    declassify(digest, sizeof digest);
    return paserk_encode<std::string>(id_header, digest);
}

}
