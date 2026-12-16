#pragma once

/**
 * cb2::Public: cb2.public tokens, present only under CB2_HAS_PQ.
 *
 *   h    = "cb2.public."
 *   m2   = PAE(h, m, f, i)
 *   sig  = Ed25519-sign(sk_ed, m2) || ML-DSA-65-sign(sk_ml, m2, ctx = h), 3373 bytes
 *   body = m || sig
 *   token = h || base64url(body) [ || "." || base64url(f) ]
 *
 * A token verifies only when both halves verify under the matching halves
 * of the public key. The ML-DSA half carries the header as its FIPS 204
 * context string, so the same key signing anything else, even these PAE
 * bytes under another context, yields nothing a cb2.public verifier
 * accepts. The pre-authentication encoding is public, so it is built in
 * plain memory: inside the output buffer when it fits there (the usual
 * case), otherwise in one heap allocation.
 *
 * The construction is detail::PublicCore, which takes the header as a
 * parameter; Public is its cb2.public instance.
 */

#ifdef CB2_HAS_PQ

#include "detail/public_core.hpp"
#include "keys.hpp"
#include "result.hpp"

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace cb2 {

class Public {
public:
    static constexpr std::string_view HEADER = "cb2.public.";
    static constexpr std::size_t ED_SIG_BYTES = detail::PublicCore::ED_SIG_BYTES;
    static constexpr std::size_t ML_SIG_BYTES = detail::PublicCore::ML_SIG_BYTES;
    static constexpr std::size_t SIG_BYTES = detail::PublicCore::SIG_BYTES;

    [[nodiscard]] static constexpr std::size_t
    token_len(std::size_t msg_len, std::size_t footer_len) noexcept {
        return detail::PublicCore::token_len(HEADER, msg_len, footer_len);
    }

    [[nodiscard]] static constexpr std::size_t max_token_len() noexcept {
        return detail::PublicCore::max_token_len(HEADER);
    }

    /// Bytes the decoded body and footer of a token of this length need.
    [[nodiscard]] static constexpr std::size_t open_capacity(std::size_t token_len) noexcept {
        return detail::PublicCore::open_capacity(HEADER, token_len);
    }

    /// Output capacity verify_into requires: the decoded region plus the
    /// scratch for the pre-authentication encoding. 0 for a length no
    /// valid token has.
    [[nodiscard]] static constexpr std::size_t
    verify_capacity(std::size_t token_len, std::size_t footer_len, std::size_t implicit_len) noexcept {
        return detail::PublicCore::verify_capacity(HEADER, token_len, footer_len, implicit_len);
    }

    /// Signs msg into out, which must hold token_len(msg.size(),
    /// footer.size()) bytes and overlap no input. On success out_len is that
    /// length, otherwise 0.
    [[nodiscard]] static Status
    sign_into(std::span<uint8_t> out, std::size_t& out_len, const SecretKey& key,
              std::span<const uint8_t> msg, std::span<const uint8_t> footer = {},
              std::span<const uint8_t> implicit = {}) noexcept {
        return detail::PublicCore::sign_into(HEADER, out, out_len, key, msg, footer, implicit);
    }

    /// Verifies token under key into out, which must hold
    /// verify_capacity(token.size(), expected_footer.size(), implicit.size())
    /// bytes and overlap no input. On success the message is out[0, out_len)
    /// and the rest of the region is zero; on failure the region is zero and
    /// out_len is 0.
    [[nodiscard]] static Status
    verify_into(std::span<uint8_t> out, std::size_t& out_len, std::string_view token,
                const PublicKey& key, std::span<const uint8_t> expected_footer = {},
                std::span<const uint8_t> implicit = {}) noexcept {
        return detail::PublicCore::verify_into(HEADER, out, out_len, token, key, expected_footer, implicit);
    }

    /// Signs msg and returns the token text. One allocation.
    [[nodiscard]] static Result<std::string>
    sign(const SecretKey& key, std::span<const uint8_t> msg, std::span<const uint8_t> footer = {},
         std::span<const uint8_t> implicit = {}) {
        return detail::PublicCore::sign(HEADER, key, msg, footer, implicit);
    }

    /// Verifies token and returns the message. One allocation. A token
    /// longer than max_token_bytes is too_large before any of it is read;
    /// the default keeps a garbage token from costing a 48 MiB buffer.
    [[nodiscard]] static Result<std::vector<uint8_t>>
    verify(std::string_view token, const PublicKey& key, std::span<const uint8_t> expected_footer = {},
           std::span<const uint8_t> implicit = {},
           std::size_t max_token_bytes = DEFAULT_RAW_MAX_TOKEN_BYTES) {
        return detail::PublicCore::verify(HEADER, token, key, expected_footer, implicit, max_token_bytes);
    }
};

}

#endif
