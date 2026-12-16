#pragma once

/**
 * The cb2.local construction, parameterised by its header so that the
 * kcb2.local-wrap key wrapping reuses it byte for byte.
 *
 * Inputs: a 32-byte key K, a 32-byte nonce n, a message m, a footer f and
 * an implicit assertion i.
 *
 *   Ek || n2 || Ak = BLAKE3-keyed(K, h || n), 88 bytes of extendable output
 *                    (Ek 32 bytes, n2 24 bytes, Ak 32 bytes)
 *   c              = XChaCha20(Ek, n2) XOR m
 *   t              = BLAKE3-keyed(Ak, PAE(h, n, c, f, i)), 32 bytes
 *   token          = h || base64url(n || c || t) [ || "." || base64url(f) ]
 *
 * Opening checks the header, decodes the body and the footer, compares the
 * footer in constant time, recomputes t and compares it with
 * crypto_verify_32, and only then decrypts. Every token-dependent failure
 * is the single verdict Status::invalid. The derived keys live in a stack
 * struct that is wiped on every path.
 */

#include "../result.hpp"
#include "base64url.hpp"
#include "blake3.hpp"
#include "nonce.hpp"
#include "pae.hpp"
#include "secure.hpp"
#include "token_text.hpp"
#include "xchacha20.hpp"

#include <sodium.h>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <string>
#include <string_view>
#include <utility>

namespace cb2::detail {

inline constexpr std::size_t LOCAL_KEY_BYTES = 32;
inline constexpr std::size_t LOCAL_NONCE_BYTES = 32;
inline constexpr std::size_t LOCAL_TAG_BYTES = 32;
inline constexpr std::size_t LOCAL_EK_BYTES = 32;
inline constexpr std::size_t LOCAL_N2_BYTES = 24;
inline constexpr std::size_t LOCAL_AK_BYTES = 32;
inline constexpr std::size_t LOCAL_SPLIT_BYTES = LOCAL_EK_BYTES + LOCAL_N2_BYTES + LOCAL_AK_BYTES;
inline constexpr std::size_t LOCAL_OVERHEAD = LOCAL_NONCE_BYTES + LOCAL_TAG_BYTES;

struct LocalKeys {
    uint8_t split[LOCAL_SPLIT_BYTES];
    uint8_t tag[LOCAL_TAG_BYTES];
    [[nodiscard]] const uint8_t* ek() const noexcept { return split; }
    [[nodiscard]] const uint8_t* n2() const noexcept { return split + LOCAL_EK_BYTES; }
    [[nodiscard]] const uint8_t* ak() const noexcept { return split + LOCAL_EK_BYTES + LOCAL_N2_BYTES; }
    LocalKeys() noexcept : split{}, tag{} {}
    LocalKeys(const LocalKeys&) = delete;
    LocalKeys& operator=(const LocalKeys&) = delete;
    ~LocalKeys() { wipe(this, sizeof *this); }
};

class LocalCore : public TokenShape<LOCAL_OVERHEAD> {
public:
    /// Seals msg under key with the given 32-byte nonce. out must hold
    /// token_len(h, msg.size(), footer.size()) bytes and overlap no input.
    [[nodiscard]] static Status
    seal(std::string_view h, std::span<uint8_t> out, std::size_t& out_len, const uint8_t* key,
         std::span<const uint8_t> msg, std::span<const uint8_t> footer,
         std::span<const uint8_t> implicit, const uint8_t* nonce) noexcept {
        out_len = 0;
        const std::size_t need = token_len(h, msg.size(), footer.size());
        if (need == 0 || out.size() < need || !within_limits(h, msg, footer, implicit)) return Status::argument;
        if (!disjoint(out, {msg, footer, implicit, {key, LOCAL_KEY_BYTES}, {nonce, LOCAL_NONCE_BYTES}}))
            return Status::argument;
        if (!ensure_sodium()) return Status::internal;
        const std::size_t raw_len = LOCAL_OVERHEAD + msg.size();
        uint8_t* raw = raw_body(out, h, raw_len);
        if (!protect({raw, raw_len}, h, key, msg, footer, implicit, nonce)) {
            wipe(out.data(), need);
            return Status::internal;
        }
        declassify(raw, raw_len);
        out_len = finish_token(out, h, raw, raw_len, footer);
        return Status::ok;
    }

    /// Authenticates and decrypts token. out must hold
    /// open_capacity(h, token.size()) bytes and overlap no input. On success
    /// the message is out[0, out_len) and the rest of that region is zero;
    /// on failure the region is zero and out_len is 0.
    [[nodiscard]] static Status
    open(std::string_view h, std::span<uint8_t> out, std::size_t& out_len, std::string_view token,
         const uint8_t* key, std::span<const uint8_t> expected_footer,
         std::span<const uint8_t> implicit) noexcept {
        out_len = 0;
        const std::size_t cap = open_capacity(h, token.size());
        if (out.size() < cap || !within_limits(h, {}, expected_footer, implicit)) return Status::argument;
        if (!disjoint(out, {as_bytes(token), expected_footer, implicit, {key, LOCAL_KEY_BYTES}}))
            return Status::argument;
        if (!ensure_sodium()) return Status::internal;
        const Status s = open_impl(h, out.first(cap), out_len, token, key, expected_footer, implicit);
        if (s == Status::ok) return s;
        if (cap != 0) wipe(out.data(), cap);
        out_len = 0;
        return s;
    }

    /// The raw body n || c || t of a token, without the text layer: what
    /// kcb2.seal places after its KEM ciphertext. body must hold
    /// LOCAL_OVERHEAD + msg.size() bytes and overlap no input.
    [[nodiscard]] static Status
    seal_body(std::string_view h, std::span<uint8_t> body, const uint8_t* key, std::span<const uint8_t> msg,
              std::span<const uint8_t> footer, std::span<const uint8_t> implicit, const uint8_t* nonce) noexcept {
        if (!within_limits(h, msg, footer, implicit) || body.size() != LOCAL_OVERHEAD + msg.size())
            return Status::argument;
        if (!disjoint(body, {msg, footer, implicit, {key, LOCAL_KEY_BYTES}, {nonce, LOCAL_NONCE_BYTES}}))
            return Status::argument;
        if (!ensure_sodium()) return Status::internal;
        if (protect(body, h, key, msg, footer, implicit, nonce)) return Status::ok;
        wipe(body.data(), body.size());
        return Status::internal;
    }

    /// Authenticates and decrypts a raw body n || c || t into out, which
    /// must hold body.size() - LOCAL_OVERHEAD bytes and overlap no input.
    /// On failure out holds nothing of the message.
    [[nodiscard]] static Status
    open_body(std::string_view h, std::span<uint8_t> out, std::span<const uint8_t> body, const uint8_t* key,
              std::span<const uint8_t> footer, std::span<const uint8_t> implicit) noexcept {
        if (!within_limits(h, out, footer, implicit) || body.size() < LOCAL_OVERHEAD ||
            out.size() != body.size() - LOCAL_OVERHEAD)
            return Status::argument;
        if (!disjoint(out, {body, footer, implicit, {key, LOCAL_KEY_BYTES}})) return Status::argument;
        if (!ensure_sodium()) return Status::internal;
        LocalKeys k;
        if (!authentic(k, h, key, body, footer, implicit)) return Status::invalid;
        if (xchacha20_xor(out.data(), body.data() + LOCAL_NONCE_BYTES, out.size(), k.n2(), k.ek())) return Status::ok;
        wipe(out.data(), out.size());
        return Status::internal;
    }

    /// seal into a string of its own, under a fresh nonce. Only test builds
    /// pass a nonce, to produce known-answer vectors.
    [[nodiscard]] static Result<std::string>
    seal_text(std::string_view h, const uint8_t* key, std::span<const uint8_t> msg, std::span<const uint8_t> footer,
              std::span<const uint8_t> implicit, const uint8_t* nonce = nullptr) {
        const std::size_t need = token_len(h, msg.size(), footer.size());
        if (need == 0) return Failure{Error::argument};
        uint8_t fresh[LOCAL_NONCE_BYTES];
        if (nonce == nullptr) {
            if (!ensure_sodium()) return Failure{Error::internal};
            fresh_nonce(fresh, sizeof fresh);
            nonce = fresh;
        }
        std::string text(need, '\0');
        std::size_t n = 0;
        const Status s = seal(h, writable(text), n, key, msg, footer, implicit, nonce);
        if (s != Status::ok) return Failure{to_error(s)};
        return Result<std::string>::ok(std::move(text));
    }

    /// open into wiped memory of its own.
    [[nodiscard]] static Result<SecureBytes>
    open_text(std::string_view h, std::string_view token, const uint8_t* key,
              std::span<const uint8_t> expected_footer, std::span<const uint8_t> implicit) {
        const std::size_t cap = open_capacity(h, token.size());
        if (cap == 0) return Failure{Error::invalid};
        SecureBytes msg(cap);
        std::size_t n = 0;
        const Status s = open(h, msg, n, token, key, expected_footer, implicit);
        if (s != Status::ok) return Failure{to_error(s)};
        msg.resize(n);
        return Result<SecureBytes>::ok(std::move(msg));
    }

private:
    [[nodiscard]] static bool within_limits(std::string_view h, std::span<const uint8_t> msg,
                                            std::span<const uint8_t> footer,
                                            std::span<const uint8_t> implicit) noexcept {
        return h.size() <= MAX_HEADER_BYTES && msg.size() <= MAX_INPUT_BYTES && footer.size() <= MAX_INPUT_BYTES &&
               implicit.size() <= MAX_INPUT_BYTES;
    }

    /// Derives the keys, encrypts msg and tags it: writes n || c || t to
    /// body, which is as long as they are. False when the cipher fails; the
    /// caller then wipes what was written.
    [[nodiscard]] static bool
    protect(std::span<uint8_t> body, std::string_view h, const uint8_t* key, std::span<const uint8_t> msg,
            std::span<const uint8_t> footer, std::span<const uint8_t> implicit, const uint8_t* nonce) noexcept {
        uint8_t* c = body.data() + LOCAL_NONCE_BYTES;
        LocalKeys k;
        derive(k, key, h, nonce);
        std::memcpy(body.data(), nonce, LOCAL_NONCE_BYTES);
        if (!xchacha20_xor(c, msg.data(), msg.size(), k.n2(), k.ek())) return false;
        mac(k, c + msg.size(), h, nonce, {c, msg.size()}, footer, implicit);
        return true;
    }

    /// Derives the keys for body, n || c || t, and checks its tag in
    /// constant time.
    [[nodiscard]] static bool
    authentic(LocalKeys& k, std::string_view h, const uint8_t* key, std::span<const uint8_t> body,
              std::span<const uint8_t> footer, std::span<const uint8_t> implicit) noexcept {
        const uint8_t* n = body.data();
        const std::span<const uint8_t> c = body.subspan(LOCAL_NONCE_BYTES, body.size() - LOCAL_OVERHEAD);
        derive(k, key, h, n);
        mac(k, k.tag, h, n, c, footer, implicit);
        const int forged = crypto_verify_32(c.data() + c.size(), k.tag);
        declassify(&forged, sizeof forged);
        return forged == 0;
    }

    static void derive(LocalKeys& k, const uint8_t* key, std::string_view h,
                       const uint8_t* n) noexcept {
        Blake3Keyed hk(key);
        hk.update(as_bytes(h).data(), h.size());
        hk.update(n, LOCAL_NONCE_BYTES);
        hk.finalize(k.split, LOCAL_SPLIT_BYTES);
    }

    static void mac(const LocalKeys& k, uint8_t* tag, std::string_view h, const uint8_t* n,
                    std::span<const uint8_t> c, std::span<const uint8_t> f,
                    std::span<const uint8_t> i) noexcept {
        Blake3Keyed hm(k.ak());
        BufferedSink<Blake3Keyed> sink(hm);
        pae_stream(sink, {as_bytes(h), {n, LOCAL_NONCE_BYTES}, c, f, i});
        sink.flush();
        hm.finalize(tag, LOCAL_TAG_BYTES);
    }

    [[nodiscard]] static Status
    open_impl(std::string_view h, std::span<uint8_t> work, std::size_t& out_len, std::string_view token,
              const uint8_t* key, std::span<const uint8_t> expected_footer,
              std::span<const uint8_t> implicit) noexcept {
        Split s{};
        if (work.empty() || !split_token(token, h, !expected_footer.empty(), s)) return Status::invalid;
        std::size_t raw_len = 0;
        if (!b64::decode(work.data(), work.size(), s.body, s.body_len, raw_len) || raw_len < LOCAL_OVERHEAD)
            return Status::invalid;
        if (!footer_matches(work.data() + raw_len, work.size() - raw_len, s, expected_footer))
            return Status::invalid;
        LocalKeys k;
        if (!authentic(k, h, key, work.first(raw_len), expected_footer, implicit)) return Status::invalid;
        const std::size_t len = raw_len - LOCAL_OVERHEAD;
        std::memmove(work.data(), work.data() + LOCAL_NONCE_BYTES, len);
        if (!xchacha20_xor(work.data(), work.data(), len, k.n2(), k.ek())) return Status::internal;
        wipe(work.data() + len, work.size() - len);
        out_len = len;
        return Status::ok;
    }
};

}
