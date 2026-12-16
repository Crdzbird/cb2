#pragma once

/**
 * CompactClaims: the payload of cb3 tokens, the claims in the strict CBOR
 * profile of cbor.hpp, with the registered claims under the integer keys 1
 * to 8 (iss, sub, aud, exp, nbf, iat, jti, cnf), times as integers, a
 * canonical UUID jti as 16 bytes and cnf as the key bytes (PROTOCOL.md
 * section 15.3).
 */

#include "cbor.hpp"
#include "claim_table.hpp"
#include "claims.hpp"
#include "detail/paserk.hpp"
#include "detail/secure.hpp"
#include "holder.hpp"
#include "json.hpp"
#include "keys.hpp"
#include "result.hpp"
#include "rfc3339.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cb2 {

/// The cb3 claims payload: Claims to and from the CBOR profile.
class CompactClaims {
public:
    static constexpr uint64_t KEY_ISS = 1;
    static constexpr uint64_t KEY_SUB = 2;
    static constexpr uint64_t KEY_AUD = 3;
    static constexpr uint64_t KEY_EXP = 4;
    static constexpr uint64_t KEY_NBF = 5;
    static constexpr uint64_t KEY_IAT = 6;
    static constexpr uint64_t KEY_JTI = 7;
    static constexpr uint64_t KEY_CNF = 8;
    /// The instants an RFC 3339 time claim of cb2 can name.
    static constexpr Seconds MIN_TIME = Rfc3339::MIN;
    static constexpr Seconds MAX_TIME = Rfc3339::MAX;
    static constexpr uint8_t CNF_LOCAL = 1;
    static constexpr uint8_t CNF_PUBLIC = 2;
    static constexpr std::size_t CNF_PUBLIC_KEY_BYTES = 1984;
    static constexpr std::size_t UUID_BYTES = 16;

    /// The payload of a cb3 token. argument when an identifier breaks the
    /// policy, a time lies outside MIN_TIME..MAX_TIME, cnf is not a
    /// kcb2.local or kcb2.public key string, or a custom claim holds a
    /// number that is not an int64 integer in canonical form. With a
    /// table, an iss or aud equal to an entry is written as its index.
    [[nodiscard]] static Result<std::string> encode(const Claims& c, const ClaimTable* table = nullptr) {
        const auto payload = encode_secure(c, table);
        if (payload.is_err()) return Failure{payload.error()};
        return Result<std::string>::ok(std::string(std::string_view(payload.value())));
    }

    /// encode in wiped memory, for claims whose cnf is a proof key.
    [[nodiscard]] static Result<SecureString> encode_secure(const Claims& c, const ClaimTable* table = nullptr) {
        if (!c.text_ok()) return Failure{Error::argument};
        std::size_t count = c.custom_.size();
        for (const auto* t : {&c.exp, &c.nbf, &c.iat}) {
            if (*t && (**t < MIN_TIME || **t > MAX_TIME)) return Failure{Error::argument};
            count += *t ? 1U : 0U;
        }
        for (const auto* s : {&c.iss, &c.sub, &c.aud, &c.jti, &c.cnf}) count += *s ? 1U : 0U;
        SecureString out;
        out.reserve(c.json_size());
        cbor::Writer::head(out, cbor::MAJOR_MAP, count);
        auto key = [&out](uint64_t k) { cbor::Writer::head(out, cbor::MAJOR_UINT, k); };
        if (c.iss) { key(KEY_ISS); named(out, *c.iss, table); }
        if (c.sub) { key(KEY_SUB); cbor::Writer::text(out, *c.sub); }
        if (c.aud) { key(KEY_AUD); named(out, *c.aud, table); }
        if (c.exp) { key(KEY_EXP); cbor::Writer::integer(out, *c.exp); }
        if (c.nbf) { key(KEY_NBF); cbor::Writer::integer(out, *c.nbf); }
        if (c.iat) { key(KEY_IAT); cbor::Writer::integer(out, *c.iat); }
        if (c.jti) {
            key(KEY_JTI);
            uint8_t u[UUID_BYTES];
            if (uuid_bytes(*c.jti, u)) {
                cbor::Writer::bytes(out, {u, UUID_BYTES});
            } else {
                cbor::Writer::text(out, *c.jti);
            }
        }
        if (c.cnf) {
            key(KEY_CNF);
            if (!write_cnf(out, *c.cnf)) return Failure{Error::argument};
        }
        for (const auto& [name, value] : c.custom_) {
            cbor::Writer::text(out, name);
            if (!cbor::Writer::value(out, value)) return Failure{Error::argument};
        }
        return Result<SecureString>::ok(std::move(out));
    }

    /// Claims from an authenticated cb3 payload; claims_malformed for
    /// anything outside the profile (PROTOCOL.md 15.3 and 15.5) or an
    /// identifier that breaks the policy. table is the one the token was
    /// authenticated under, or nullptr.
    [[nodiscard]] static Result<Claims> decode(std::span<const uint8_t> payload, const ClaimTable* table = nullptr) {
        cbor::Reader r(payload);
        cbor::Head h;
        if (!r.head(h) || h.major != cbor::MAJOR_MAP || h.arg > r.left() / 2) return malformed();
        Claims c;
        if (h.arg > KEY_CNF) c.custom_.reserve(static_cast<std::size_t>(h.arg));
        uint64_t last = 0;
        bool custom = false;
        for (uint64_t k = 0; k < h.arg; ++k) {
            cbor::Head kh;
            if (!r.head(kh)) return malformed();
            if (kh.major == cbor::MAJOR_UINT) {
                if (custom || kh.arg <= last || kh.arg > KEY_CNF || !registered(r, kh.arg, c, table)) return malformed();
                last = kh.arg;
                continue;
            }
            std::string name;
            if (!r.text_after(kh, name) || name.empty() || Claims::is_registered(name)) return malformed();
            for (const auto& [existing, v] : c.custom_) if (existing == name) return malformed();
            json::Value v;
            if (!r.value(v, 1, json::DEFAULT_MAX_DEPTH)) return malformed();
            c.custom_.emplace_back(std::move(name), std::move(v));
            custom = true;
        }
        if (!r.at_end() || !c.text_ok()) return malformed();
        return Result<Claims>::ok(std::move(c));
    }

    /// Whether s is a UUID in canonical form (36 characters, lowercase
    /// hex, hyphens after the 8th, 12th, 16th and 20th digit), and its 16
    /// bytes when it is.
    [[nodiscard]] static bool uuid_bytes(std::string_view s, uint8_t out[UUID_BYTES]) noexcept {
        if (s.size() != 36) return false;
        std::size_t o = 0;
        for (std::size_t i = 0; i < 36;) {
            if (i == 8 || i == 13 || i == 18 || i == 23) {
                if (s[i] != '-') return false;
                ++i;
                continue;
            }
            const int hi = nibble(s[i]);
            const int lo = nibble(s[i + 1]);
            if (hi < 0 || lo < 0) return false;
            out[o++] = static_cast<uint8_t>(hi << 4 | lo);
            i += 2;
        }
        return true;
    }

    /// The canonical text of a 16-byte UUID.
    [[nodiscard]] static std::string uuid_text(const uint8_t* b) {
        static constexpr char HEX[] = "0123456789abcdef";
        std::string s;
        s.reserve(36);
        for (std::size_t i = 0; i < UUID_BYTES; ++i) {
            if (i == 4 || i == 6 || i == 8 || i == 10) s += '-';
            s += HEX[b[i] >> 4];
            s += HEX[b[i] & 0x0f];
        }
        return s;
    }

private:
    [[nodiscard]] static Failure malformed() noexcept { return Failure{Error::claims_malformed}; }

    [[nodiscard]] static int nibble(char c) noexcept {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        return -1;
    }

    [[nodiscard]] static bool write_cnf(SecureString& out, std::string_view cnf) {
        if (cnf.starts_with(Holder::CNF_LOCAL_PREFIX)) {
            detail::SecureArray<1 + LocalKey::BYTES> b;
            b.v[0] = CNF_LOCAL;
            if (!detail::paserk_decode(LocalKey::PASERK_HEADER, cnf, b.v + 1, LocalKey::BYTES)) return false;
            cbor::Writer::bytes(out, {b.v, sizeof b.v});
            return true;
        }
        if (!cnf.starts_with(Holder::CNF_PUBLIC_PREFIX)) return false;
        std::vector<uint8_t> b(1 + CNF_PUBLIC_KEY_BYTES);
        b[0] = CNF_PUBLIC;
        if (!detail::paserk_decode(Holder::CNF_PUBLIC_PREFIX, cnf, b.data() + 1, CNF_PUBLIC_KEY_BYTES)) return false;
        cbor::Writer::bytes(out, b);
        return true;
    }

    static void named(SecureString& out, const std::string& value, const ClaimTable* table) {
        const auto index = table != nullptr ? table->index_of(value) : std::nullopt;
        if (index) {
            cbor::Writer::head(out, cbor::MAJOR_UINT, *index);
            return;
        }
        cbor::Writer::text(out, value);
    }

    /// An iss or aud: a text not in the table, or the index of an entry.
    [[nodiscard]] static bool read_named(cbor::Reader& r, const cbor::Head& h, const ClaimTable* table,
                                         std::optional<std::string>& out) {
        if (h.major == cbor::MAJOR_UINT) {
            const std::string* entry = table != nullptr ? table->at(h.arg) : nullptr;
            if (entry == nullptr) return false;
            out = *entry;
            return true;
        }
        return r.text_after(h, out.emplace()) && (table == nullptr || !table->index_of(*out));
    }

    [[nodiscard]] static bool registered(cbor::Reader& r, uint64_t key, Claims& c, const ClaimTable* table) {
        cbor::Head h;
        if (!r.head(h)) return false;
        switch (key) {
            case KEY_ISS: return read_named(r, h, table, c.iss);
            case KEY_SUB: return r.text_after(h, c.sub.emplace());
            case KEY_AUD: return read_named(r, h, table, c.aud);
            case KEY_EXP: return time(h, c.exp);
            case KEY_NBF: return time(h, c.nbf);
            case KEY_IAT: return time(h, c.iat);
            case KEY_JTI: return jti(r, h, c);
            case KEY_CNF: return read_cnf(r, h, c);
            default: return false;
        }
    }

    [[nodiscard]] static bool time(const cbor::Head& h, std::optional<Seconds>& out) noexcept {
        int64_t t = 0;
        if (!cbor::Reader::integer_after(h, t) || t < MIN_TIME || t > MAX_TIME) return false;
        out = t;
        return true;
    }

    [[nodiscard]] static bool jti(cbor::Reader& r, const cbor::Head& h, Claims& c) {
        if (h.major == cbor::MAJOR_BYTES) {
            std::span<const uint8_t> b;
            if (!r.take(h, b) || b.size() != UUID_BYTES) return false;
            c.jti = uuid_text(b.data());
            return true;
        }
        uint8_t u[UUID_BYTES];
        return r.text_after(h, c.jti.emplace()) && !uuid_bytes(*c.jti, u);
    }

    [[nodiscard]] static bool read_cnf(cbor::Reader& r, const cbor::Head& h, Claims& c) {
        std::span<const uint8_t> b;
        if (h.major != cbor::MAJOR_BYTES || !r.take(h, b) || b.empty()) return false;
        if (b[0] == CNF_LOCAL && b.size() == 1 + LocalKey::BYTES) {
            c.cnf = detail::paserk_encode<std::string>(LocalKey::PASERK_HEADER, b.subspan(1));
            return true;
        }
        if (b[0] != CNF_PUBLIC || b.size() != 1 + CNF_PUBLIC_KEY_BYTES) return false;
        c.cnf = detail::paserk_encode<std::string>(Holder::CNF_PUBLIC_PREFIX, b.subspan(1));
        return true;
    }
};

}
