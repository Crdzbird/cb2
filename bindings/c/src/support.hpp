#pragma once

/**
 * What every entry point of the C ABI shares: the handles, the conversions
 * between C arguments and the C++ library, the malloc'd results and the
 * barrier no exception passes.
 *
 * A handle says with available whether its purpose is part of this build.
 * The functions over handles are templates that answer CB2_UNAVAILABLE
 * (or NULL) for one that is not, without compiling the rest, so each entry
 * point is written once for every build.
 */

#include "cb2_c.h"

#include <cb2/cb2.hpp>

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>

struct cb2_local_key {
    static constexpr bool available = true;
    cb2::LocalKey key;
};

struct cb2_claim_table {
    cb2::ClaimTable table;
};

#ifdef CB2_HAS_PQ
struct cb2_secret_key {
    static constexpr bool available = true;
    using Raw = cb2::Public;
    cb2::SecretKey key;
};
struct cb2_public_key {
    static constexpr bool available = true;
    using Raw = cb2::Public;
    cb2::PublicKey key;
};
#else
struct cb2_secret_key {
    static constexpr bool available = false;
};
struct cb2_public_key {
    static constexpr bool available = false;
};
#endif

#ifdef CB2_HAS_SEAL
struct cb2_recipient_key {
    static constexpr bool available = true;
    using Raw = cb2::Seal;
    cb2::RecipientKey key;
};
struct cb2_recipient_public_key {
    static constexpr bool available = true;
    using Raw = cb2::Seal;
    cb2::RecipientPublicKey key;
};
#else
struct cb2_recipient_key {
    static constexpr bool available = false;
};
struct cb2_recipient_public_key {
    static constexpr bool available = false;
};
#endif

namespace cb2_c {

/// The claims API, reached through the type of a key: the functions for a
/// purpose this build does not have are then looked up only if used.
template <class Key>
struct Api {
    using Token = cb2::Token;
    using CompactToken = cb2::CompactToken;
    using HolderProof = cb2::HolderProof;
};

template <class... P>
[[nodiscard]] bool any_null(const P*... p) noexcept {
    return ((p == nullptr) || ...);
}

[[nodiscard]] inline int code_of(cb2::Error e) noexcept { return static_cast<int>(e) + 1; }

[[nodiscard]] inline std::string_view text_of(const char* p, std::size_t n) noexcept {
    return p == nullptr ? std::string_view() : std::string_view(p, n);
}

[[nodiscard]] inline std::span<const uint8_t> bytes_of(const uint8_t* p, std::size_t n) noexcept {
    return p == nullptr ? std::span<const uint8_t>() : std::span<const uint8_t>(p, n);
}

[[nodiscard]] inline std::string_view implicit_of(const uint8_t* p, std::size_t n) noexcept {
    return text_of(reinterpret_cast<const char*>(p), n);
}

/// Runs f, which returns a code; CB2_INTERNAL when it throws.
template <class F>
[[nodiscard]] int guarded(F&& f) noexcept {
    try {
        return f();
    } catch (...) {
        return CB2_INTERNAL;
    }
}

/// Runs f, which returns a malloc'd text; NULL when it throws.
template <class F>
[[nodiscard]] char* guarded_text(F&& f) noexcept {
    try {
        return f();
    } catch (...) {
        return nullptr;
    }
}

/// A malloc'd result on its way to the caller, freed if it never gets
/// there. It has one byte more than asked for, the NUL that ends a text.
class Buffer {
public:
    explicit Buffer(std::size_t n) noexcept : p_(static_cast<char*>(std::malloc(n + 1))) {}

    [[nodiscard]] bool failed() const noexcept { return p_ == nullptr; }
    [[nodiscard]] char* data() const noexcept { return p_.get(); }
    [[nodiscard]] uint8_t* bytes() const noexcept { return reinterpret_cast<uint8_t*>(p_.get()); }

    /// Ends the result after n bytes and hands it over.
    [[nodiscard]] char* release(std::size_t n) noexcept {
        p_.get()[n] = '\0';
        return p_.release();
    }

private:
    struct Free {
        void operator()(char* p) const noexcept { std::free(p); }
    };
    std::unique_ptr<char, Free> p_;
};

/// A malloc'd NUL-terminated copy; NULL when the allocation fails.
[[nodiscard]] inline char* dup_text(std::string_view s) noexcept {
    Buffer copy(s.size());
    if (copy.failed()) return nullptr;
    if (!s.empty()) std::memcpy(copy.data(), s.data(), s.size());
    return copy.release(s.size());
}

[[nodiscard]] inline int give_text(std::string_view s, char** out, std::size_t* out_len) noexcept {
    if (out == nullptr) return CB2_ARGUMENT;
    char* p = dup_text(s);
    if (p == nullptr) return CB2_INTERNAL;
    *out = p;
    if (out_len != nullptr) *out_len = s.size();
    return CB2_OK;
}

[[nodiscard]] inline int give_text(const cb2::Result<std::string>& r, char** out, std::size_t* out_len) noexcept {
    return r.is_err() ? code_of(r.error()) : give_text(r.value(), out, out_len);
}

[[nodiscard]] inline int give_bytes(std::span<const uint8_t> b, uint8_t** out, std::size_t* out_len) noexcept {
    if (any_null(out, out_len)) return CB2_ARGUMENT;
    char* p = dup_text(cb2::detail::as_text(b));
    if (p == nullptr) return CB2_INTERNAL;
    *out = reinterpret_cast<uint8_t*>(p);
    *out_len = b.size();
    return CB2_OK;
}

/// A digest of a length the caller knows.
[[nodiscard]] inline int give_digest(std::span<const uint8_t> b, uint8_t** out) noexcept {
    std::size_t n = 0;
    return give_bytes(b, out, &n);
}

/// A new handle over the key or the table r holds.
template <class Handle, class T>
[[nodiscard]] int give_handle(cb2::Result<T> r, Handle** out) {
    if (out == nullptr) return CB2_ARGUMENT;
    if (r.is_err()) return code_of(r.error());
    *out = new Handle{std::move(r).value()};
    return CB2_OK;
}

}
