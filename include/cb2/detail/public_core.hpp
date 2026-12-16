#pragma once

/**
 * The cb2.public construction, parameterised by its header so that the
 * holder proofs and the cb3 tokens reuse it byte for byte with their own
 * header as the domain string. Present only under CB2_HAS_PQ; public.hpp
 * describes it.
 */

#ifdef CB2_HAS_PQ

#include "../keys.hpp"
#include "../result.hpp"
#include "pae.hpp"
#include "pq.hpp"
#include "secure.hpp"
#include "token_text.hpp"

#include <sodium.h>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cb2::detail {

inline constexpr std::size_t PUBLIC_OVERHEAD = crypto_sign_BYTES + MlDsa65::SIG_BYTES;

static_assert(MAX_HEADER_BYTES <= MlDsa65::MAX_CTX_BYTES, "a header is also an ML-DSA context string");

/// The hybrid signature construction for a given header.
class PublicCore : public TokenShape<PUBLIC_OVERHEAD> {
public:
    static constexpr std::size_t ED_SIG_BYTES = crypto_sign_BYTES;
    static constexpr std::size_t ML_SIG_BYTES = MlDsa65::SIG_BYTES;
    static constexpr std::size_t SIG_BYTES = PUBLIC_OVERHEAD;

    /// Output capacity verify_into requires: the decoded region plus the
    /// scratch for the pre-authentication encoding; 0 for a length no valid
    /// token has.
    [[nodiscard]] static constexpr std::size_t
    verify_capacity(std::string_view h, std::size_t token_len, std::size_t footer_len,
                    std::size_t implicit_len) noexcept {
        const std::size_t cap = open_capacity(h, token_len);
        if (cap == 0) return 0;
        return cap + pae_len({h.size(), cap, footer_len, implicit_len});
    }

    [[nodiscard]] static Status
    sign_into(std::string_view h, std::span<uint8_t> out, std::size_t& out_len, const SecretKey& key,
              std::span<const uint8_t> msg, std::span<const uint8_t> footer,
              std::span<const uint8_t> implicit) noexcept {
        out_len = 0;
        const std::size_t need = token_len(h, msg.size(), footer.size());
        if (h.size() > MAX_HEADER_BYTES || need == 0 || implicit.size() > MAX_INPUT_BYTES || out.size() < need)
            return Status::argument;
        if (!disjoint(out, {msg, footer, implicit})) return Status::argument;
        if (!ensure_sodium()) return Status::internal;
        const std::size_t plen = pae_len({h.size(), msg.size(), footer.size(), implicit.size()});
        std::vector<uint8_t> heap;
        uint8_t* pae = out.data();
        if (plen > out.size()) {
            try {
                heap.resize(plen);
            } catch (...) {
                return Status::internal;
            }
            pae = heap.data();
        }
        SpanSink sink{pae};
        pae_stream(sink, {as_bytes(h), msg, footer, implicit});
        uint8_t sig[SIG_BYTES];
        if (!sign_pae(h, sig, pae, plen, key)) {
            wipe(out.data(), plen > out.size() ? need : (plen > need ? plen : need));
            return Status::internal;
        }
        declassify(sig, SIG_BYTES);
        const std::size_t raw_len = msg.size() + SIG_BYTES;
        uint8_t* raw = raw_body(out, h, raw_len);
        if (!msg.empty()) std::memmove(raw, msg.data(), msg.size());
        std::memcpy(raw + msg.size(), sig, SIG_BYTES);
        out_len = finish_token(out, h, raw, raw_len, footer);
        return Status::ok;
    }

    [[nodiscard]] static Status
    verify_into(std::string_view h, std::span<uint8_t> out, std::size_t& out_len,
                std::string_view token, const PublicKey& key, std::span<const uint8_t> expected_footer,
                std::span<const uint8_t> implicit) noexcept {
        out_len = 0;
        const std::size_t cap = verify_capacity(h, token.size(), expected_footer.size(), implicit.size());
        if (h.size() > MAX_HEADER_BYTES || expected_footer.size() > MAX_INPUT_BYTES ||
            implicit.size() > MAX_INPUT_BYTES || out.size() < cap)
            return Status::argument;
        if (!disjoint(out, {as_bytes(token), expected_footer, implicit, key.bytes()})) return Status::argument;
        if (!ensure_sodium()) return Status::internal;
        const Status s = verify_impl(h, out.first(cap), out_len, token, key, expected_footer, implicit);
        if (s == Status::ok) return s;
        if (cap != 0) wipe(out.data(), cap);
        out_len = 0;
        return s;
    }

    /// sign_into a string of its own.
    [[nodiscard]] static Result<std::string>
    sign(std::string_view h, const SecretKey& key, std::span<const uint8_t> msg,
         std::span<const uint8_t> footer, std::span<const uint8_t> implicit) {
        const std::size_t need = token_len(h, msg.size(), footer.size());
        if (need == 0) return Failure{Error::argument};
        std::string text(need, '\0');
        std::size_t n = 0;
        const Status s = sign_into(h, writable(text), n, key, msg, footer, implicit);
        if (s != Status::ok) return Failure{to_error(s)};
        return Result<std::string>::ok(std::move(text));
    }

    /// verify_into memory of its own. A token longer than max_token_bytes
    /// is too_large before any of it is read.
    [[nodiscard]] static Result<std::vector<uint8_t>>
    verify(std::string_view h, std::string_view token, const PublicKey& key,
           std::span<const uint8_t> expected_footer, std::span<const uint8_t> implicit,
           std::size_t max_token_bytes) {
        if (token.size() > max_token_bytes) return Failure{Error::too_large};
        const std::size_t cap = verify_capacity(h, token.size(), expected_footer.size(), implicit.size());
        if (cap == 0) return Failure{Error::invalid};
        std::vector<uint8_t> msg(cap);
        std::size_t n = 0;
        const Status s = verify_into(h, msg, n, token, key, expected_footer, implicit);
        if (s != Status::ok) return Failure{to_error(s)};
        msg.resize(n);
        return Result<std::vector<uint8_t>>::ok(std::move(msg));
    }

private:
    [[nodiscard]] static bool sign_pae(std::string_view h, uint8_t* sig, const uint8_t* pae,
                                       std::size_t plen, const SecretKey& key) noexcept {
        unsigned long long ed_len = 0;
        if (crypto_sign_detached(sig, &ed_len, pae, plen, KeyAccess::ed_secret(key)) != 0 ||
            ed_len != ED_SIG_BYTES)
            return false;
        return MlDsa65::sign(sig + ED_SIG_BYTES, pae, plen, as_bytes(h), KeyAccess::ml_secret(key));
    }

    static Status verify_impl(std::string_view h, std::span<uint8_t> work, std::size_t& out_len,
                              std::string_view token, const PublicKey& key,
                              std::span<const uint8_t> expected_footer,
                              std::span<const uint8_t> implicit) noexcept {
        Split s{};
        const std::size_t decoded_cap = open_capacity(h, token.size());
        if (decoded_cap == 0 || !split_token(token, h, !expected_footer.empty(), s))
            return Status::invalid;
        std::size_t raw_len = 0;
        if (!b64::decode(work.data(), decoded_cap, s.body, s.body_len, raw_len) ||
            raw_len < SIG_BYTES)
            return Status::invalid;
        if (!footer_matches(work.data() + raw_len, decoded_cap - raw_len, s, expected_footer))
            return Status::invalid;
        const std::size_t mlen = raw_len - SIG_BYTES;
        const uint8_t* m = work.data();
        const uint8_t* sig = work.data() + mlen;
        uint8_t* pae = work.data() + decoded_cap;
        const std::size_t plen = pae_len({h.size(), mlen, expected_footer.size(), implicit.size()});
        SpanSink sink{pae};
        pae_stream(sink, {as_bytes(h), {m, mlen}, expected_footer, implicit});
        const bool ed_ok = crypto_sign_verify_detached(sig, pae, plen, KeyAccess::ed_public(key)) == 0;
        const bool ml_ok = MlDsa65::verify(pae, plen, sig + ED_SIG_BYTES, ML_SIG_BYTES, as_bytes(h),
                                           KeyAccess::ml_public(key));
        if (!ed_ok || !ml_ok) return Status::invalid;
        wipe(work.data() + mlen, work.size() - mlen);
        out_len = mlen;
        return Status::ok;
    }
};

}

#endif
