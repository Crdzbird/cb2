#pragma once

/**
 * The key id every token key carries and the two footers it is bound into:
 * {"kid":"..."} for cb2 tokens and a 16-byte digest for cb3 tokens. Both
 * are made when the id is set, so that a token operation neither escapes
 * nor hashes the id again.
 */

#include "../json.hpp"
#include "blake3.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>

namespace cb2::detail {

inline constexpr std::string_view KEY_DIGEST_DOMAIN = "kcb3.kid.";
inline constexpr std::size_t KEY_DIGEST_BYTES = 16;

/// {"kid":"..."}, the footer of a cb2 token under a key with this id.
[[nodiscard]] inline std::string kid_footer(std::string_view kid) {
    SecureString f("{\"kid\":");
    json::Writer::string(f, kid);
    f += '}';
    return {f.begin(), f.end()};
}

/// A key id and the footers that bind it, worked out when it is set rather
/// than for every token. Moving one onto itself keeps it.
class KeyId {
public:
    KeyId() = default;
    KeyId(const KeyId&) = default;
    KeyId(KeyId&&) noexcept = default;
    KeyId& operator=(KeyId o) noexcept {
        id_.swap(o.id_);
        footer_.swap(o.footer_);
        digest_ = o.digest_;
        return *this;
    }
    ~KeyId() = default;

    void set(std::string id) {
        footer_ = kid_footer(id);
        domain_digest(digest_, KEY_DIGEST_DOMAIN, id);
        id_ = std::move(id);
    }
    void clear() noexcept {
        id_.reset();
        footer_.clear();
    }

    [[nodiscard]] const std::optional<std::string>& id() const noexcept { return id_; }
    [[nodiscard]] const std::string& footer() const noexcept { return footer_; }
    [[nodiscard]] std::span<const uint8_t> digest() const noexcept {
        return std::span<const uint8_t>(digest_).first(id_ ? KEY_DIGEST_BYTES : 0);
    }

private:
    std::optional<std::string> id_;
    std::string footer_;
    std::array<uint8_t, KEY_DIGEST_BYTES> digest_{};
};

/// The key id of a key type, which derives from Identified of itself.
template <class Key>
class Identified {
public:
    /// The id bound into tokens, if any. Defaults to the PASERK id.
    [[nodiscard]] const std::optional<std::string>& key_id() const noexcept { return kid_.id(); }
    Key& set_key_id(std::string id) {
        kid_.set(std::move(id));
        return static_cast<Key&>(*this);
    }
    Key& clear_key_id() noexcept {
        kid_.clear();
        return static_cast<Key&>(*this);
    }
    /// The footer cb2 tokens bind this key's id into; empty for no id.
    [[nodiscard]] const std::string& footer() const noexcept { return kid_.footer(); }
    /// The footer cb3 tokens bind this key's id into; empty for no id.
    [[nodiscard]] std::span<const uint8_t> compact_footer() const noexcept { return kid_.digest(); }

protected:
    /// The id of another key, or none.
    void bind_id(const std::optional<std::string>& id) {
        if (id) return kid_.set(*id);
        kid_.clear();
    }

private:
    friend Key;
    Identified() = default;

    KeyId kid_;
};

}
