/**
 * The C ABI's keys: making, importing, exporting and naming the five kinds
 * of key, and wrapping and sealing a local key.
 */

#include "support.hpp"

namespace cb2_c {
namespace {

template <class Handle>
using KeyOf = decltype(Handle::key);

template <class Handle>
[[nodiscard]] int generate(Handle** out) noexcept {
    if constexpr (!Handle::available) return CB2_UNAVAILABLE;
    else return guarded([&]() -> int {
        if (out == nullptr) return CB2_ARGUMENT;
        return give_handle(KeyOf<Handle>::generate(), out);
    });
}

template <class Handle>
[[nodiscard]] int from_bytes(const uint8_t* bytes, std::size_t len, Handle** out) noexcept {
    if constexpr (!Handle::available) return CB2_UNAVAILABLE;
    else return guarded([&]() -> int { return give_handle(KeyOf<Handle>::from_bytes(bytes_of(bytes, len)), out); });
}

template <class Handle>
[[nodiscard]] int from_paserk(const char* text, std::size_t len, Handle** out) noexcept {
    if constexpr (!Handle::available) return CB2_UNAVAILABLE;
    else return guarded([&]() -> int { return give_handle(KeyOf<Handle>::from_paserk(text_of(text, len)), out); });
}

template <class Handle>
[[nodiscard]] char* to_paserk(const Handle* key) noexcept {
    if constexpr (!Handle::available) return nullptr;
    else return guarded_text([&] { return key == nullptr ? nullptr : dup_text(key->key.to_paserk()); });
}

template <class Handle>
[[nodiscard]] char* paserk_id(const Handle* key) noexcept {
    if constexpr (!Handle::available) return nullptr;
    else return guarded_text([&] { return key == nullptr ? nullptr : dup_text(key->key.paserk_id()); });
}

template <class Handle, class PublicHandle>
[[nodiscard]] int public_key(const Handle* key, PublicHandle** out) noexcept {
    if constexpr (!Handle::available) return CB2_UNAVAILABLE;
    else return guarded([&]() -> int {
        if (any_null(key, out)) return CB2_ARGUMENT;
        *out = new PublicHandle{key->key.public_key()};
        return CB2_OK;
    });
}

template <class Handle>
[[nodiscard]] char* key_id(const Handle* key) noexcept {
    if constexpr (!Handle::available) return nullptr;
    else return key == nullptr || !key->key.key_id() ? nullptr : dup_text(*key->key.key_id());
}

template <class Handle>
[[nodiscard]] int set_key_id(Handle* key, const char* id, std::size_t len) noexcept {
    if constexpr (!Handle::available) return CB2_UNAVAILABLE;
    else return guarded([&]() -> int {
        if (key == nullptr || !cb2::text::identifier_ok(text_of(id, len))) return CB2_ARGUMENT;
        key->key.set_key_id(std::string(text_of(id, len)));
        return CB2_OK;
    });
}

template <class Handle>
void clear_key_id(Handle* key) noexcept {
    if constexpr (Handle::available) {
        if (key != nullptr) key->key.clear_key_id();
    }
}

template <class Recipient>
[[nodiscard]] int seal(const Recipient* to, const cb2_local_key* key, char** out) noexcept {
    if constexpr (!Recipient::available) return CB2_UNAVAILABLE;
    else return guarded([&]() -> int {
        if (any_null(to, key, out)) return CB2_ARGUMENT;
        return give_text(Recipient::Raw::seal(to->key, key->key), out, nullptr);
    });
}

template <class Recipient>
[[nodiscard]] int unseal(std::string_view text, const Recipient* by, cb2_local_key** out) noexcept {
    if constexpr (!Recipient::available) return CB2_UNAVAILABLE;
    else return guarded([&]() -> int {
        if (any_null(by, out)) return CB2_ARGUMENT;
        return give_handle(Recipient::Raw::unseal(text, by->key), out);
    });
}

}
}

extern "C" {

/* Local keys */

int cb2_local_key_generate(cb2_local_key** out) { return cb2_c::generate(out); }
int cb2_local_key_from_bytes(const uint8_t* bytes, size_t len, cb2_local_key** out) { return cb2_c::from_bytes(bytes, len, out); }
int cb2_local_key_from_paserk(const char* text, size_t len, cb2_local_key** out) { return cb2_c::from_paserk(text, len, out); }
char* cb2_local_key_to_paserk(const cb2_local_key* key) { return cb2_c::to_paserk(key); }
char* cb2_local_key_paserk_id(const cb2_local_key* key) { return cb2_c::paserk_id(key); }
char* cb2_local_key_key_id(const cb2_local_key* key) { return cb2_c::key_id(key); }
int cb2_local_key_set_key_id(cb2_local_key* key, const char* id, size_t len) { return cb2_c::set_key_id(key, id, len); }
void cb2_local_key_clear_key_id(cb2_local_key* key) { cb2_c::clear_key_id(key); }
void cb2_local_key_free(cb2_local_key* key) { delete key; }

/* Signing pairs */

int cb2_secret_key_generate(cb2_secret_key** out) { return cb2_c::generate(out); }
int cb2_secret_key_from_bytes(const uint8_t* bytes, size_t len, cb2_secret_key** out) { return cb2_c::from_bytes(bytes, len, out); }
int cb2_secret_key_from_paserk(const char* text, size_t len, cb2_secret_key** out) { return cb2_c::from_paserk(text, len, out); }
char* cb2_secret_key_to_paserk(const cb2_secret_key* key) { return cb2_c::to_paserk(key); }
int cb2_secret_key_public_key(const cb2_secret_key* key, cb2_public_key** out) { return cb2_c::public_key(key, out); }
char* cb2_secret_key_key_id(const cb2_secret_key* key) { return cb2_c::key_id(key); }
int cb2_secret_key_set_key_id(cb2_secret_key* key, const char* id, size_t len) { return cb2_c::set_key_id(key, id, len); }
void cb2_secret_key_clear_key_id(cb2_secret_key* key) { cb2_c::clear_key_id(key); }
void cb2_secret_key_free(cb2_secret_key* key) { delete key; }

int cb2_public_key_from_bytes(const uint8_t* bytes, size_t len, cb2_public_key** out) { return cb2_c::from_bytes(bytes, len, out); }
int cb2_public_key_from_paserk(const char* text, size_t len, cb2_public_key** out) { return cb2_c::from_paserk(text, len, out); }
char* cb2_public_key_to_paserk(const cb2_public_key* key) { return cb2_c::to_paserk(key); }
char* cb2_public_key_paserk_id(const cb2_public_key* key) { return cb2_c::paserk_id(key); }
char* cb2_public_key_key_id(const cb2_public_key* key) { return cb2_c::key_id(key); }
int cb2_public_key_set_key_id(cb2_public_key* key, const char* id, size_t len) { return cb2_c::set_key_id(key, id, len); }
void cb2_public_key_clear_key_id(cb2_public_key* key) { cb2_c::clear_key_id(key); }
void cb2_public_key_free(cb2_public_key* key) { delete key; }

/* Recipient pairs */

int cb2_recipient_key_generate(cb2_recipient_key** out) { return cb2_c::generate(out); }
int cb2_recipient_key_from_bytes(const uint8_t* bytes, size_t len, cb2_recipient_key** out) { return cb2_c::from_bytes(bytes, len, out); }
int cb2_recipient_key_from_paserk(const char* text, size_t len, cb2_recipient_key** out) { return cb2_c::from_paserk(text, len, out); }
char* cb2_recipient_key_to_paserk(const cb2_recipient_key* key) { return cb2_c::to_paserk(key); }
int cb2_recipient_key_public_key(const cb2_recipient_key* key, cb2_recipient_public_key** out) { return cb2_c::public_key(key, out); }
char* cb2_recipient_key_paserk_id(const cb2_recipient_key* key) { return cb2_c::paserk_id(key); }
void cb2_recipient_key_free(cb2_recipient_key* key) { delete key; }

int cb2_recipient_public_key_from_bytes(const uint8_t* bytes, size_t len, cb2_recipient_public_key** out) { return cb2_c::from_bytes(bytes, len, out); }
int cb2_recipient_public_key_from_paserk(const char* text, size_t len, cb2_recipient_public_key** out) { return cb2_c::from_paserk(text, len, out); }
char* cb2_recipient_public_key_to_paserk(const cb2_recipient_public_key* key) { return cb2_c::to_paserk(key); }
char* cb2_recipient_public_key_paserk_id(const cb2_recipient_public_key* key) { return cb2_c::paserk_id(key); }
void cb2_recipient_public_key_free(cb2_recipient_public_key* key) { delete key; }

/* Wrapping and sealing */

int cb2_wrap(const cb2_local_key* wrapping, const cb2_local_key* key, char** out) {
    return cb2_c::guarded([&]() -> int {
        if (cb2_c::any_null(wrapping, key, out)) return CB2_ARGUMENT;
        return cb2_c::give_text(cb2::KeyWrap::wrap(wrapping->key, key->key), out, nullptr);
    });
}

int cb2_unwrap(const char* text, size_t len, const cb2_local_key* wrapping, cb2_local_key** out) {
    return cb2_c::guarded([&]() -> int {
        if (cb2_c::any_null(wrapping, out)) return CB2_ARGUMENT;
        return cb2_c::give_handle(cb2::KeyWrap::unwrap(cb2_c::text_of(text, len), wrapping->key), out);
    });
}

int cb2_seal(const cb2_recipient_public_key* to, const cb2_local_key* key, char** out) { return cb2_c::seal(to, key, out); }

int cb2_unseal(const char* text, size_t len, const cb2_recipient_key* by, cb2_local_key** out) {
    return cb2_c::unseal(cb2_c::text_of(text, len), by, out);
}

}
