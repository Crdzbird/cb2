#pragma once

/**
 * Claims: the registered PASETO claims (iss, sub, aud, exp, nbf, iat, jti)
 * and cnf as typed fields, the three times as Unix seconds that cb2 tokens
 * write and read as RFC 3339 timestamps, plus custom claims.
 *
 * Text is UTF-8 throughout and compared byte for byte. The identifier
 * claims (iss, sub, aud, jti, cnf), custom claim names and key ids must
 * satisfy text::identifier_ok on both sides: the issuer gets
 * Error::argument before anything is sealed or signed, the verifier gets
 * claims_malformed after authentication. See text.hpp for the policy.
 */

#include "detail/secure.hpp"
#include "json.hpp"
#include "result.hpp"
#include "rfc3339.hpp"
#include "text.hpp"

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cb2 {

class CompactClaims;

/// The registered claims plus custom claims. Custom claim names may not be
/// a registered name; string values are typed, any other JSON value is
/// kept as JSON text.
class Claims {
public:
    static constexpr std::string_view REGISTERED[] = {"iss", "sub", "aud", "exp", "nbf", "iat", "jti", "cnf"};

    Claims() = default;
    Claims(const Claims&) = default;
    Claims(Claims&&) noexcept = default;
    Claims& operator=(Claims o) noexcept {
        swap(o);
        return *this;
    }
    ~Claims() {
        if (cnf) detail::wipe(cnf->data(), cnf->size());
    }

    std::optional<std::string> iss;
    std::optional<std::string> sub;
    std::optional<std::string> aud;
    std::optional<Seconds> exp;
    std::optional<Seconds> nbf;
    std::optional<Seconds> iat;
    std::optional<std::string> jti;
    /// The key this token is bound to: a kcb2.public string (the public
    /// holder mode) or, in a cb2.local token only, a kcb2.local proof key
    /// (the local holder mode). Wiped when the claims are released.
    std::optional<std::string> cnf;

    [[nodiscard]] static bool is_registered(std::string_view name) noexcept {
        for (const auto r : REGISTERED) if (r == name) return true;
        return false;
    }

    /// Sets a custom string claim. Fails for a registered or empty name,
    /// a name that is not an identifier, or a value that is not UTF-8.
    [[nodiscard]] bool set(std::string_view name, std::string_view value) {
        if (name.empty() || is_registered(name) || !text::identifier_ok(name)) return false;
        if (!text::valid_utf8(value)) return false;
        json::Value v;
        v.kind = json::Value::Kind::string;
        v.text.assign(value);
        put(name, std::move(v));
        return true;
    }

    /// Deepest nesting a custom claim value may have: one level less than
    /// the reader's limit, since the value sits inside the payload object.
    static constexpr std::size_t MAX_CUSTOM_DEPTH = json::DEFAULT_MAX_DEPTH - 1;

    /// Sets a custom claim from JSON text, which must be one valid value
    /// nested at most MAX_CUSTOM_DEPTH deep, so that the verifier's reader
    /// accepts it inside the payload.
    [[nodiscard]] bool set_json(std::string_view name, std::string_view json_text) {
        if (name.empty() || is_registered(name) || !text::identifier_ok(name)) return false;
        json::Value v;
        if (!json::Reader::parse(json_text, v, MAX_CUSTOM_DEPTH)) return false;
        put(name, std::move(v));
        return true;
    }

    /// A custom string claim, if present and a string.
    [[nodiscard]] std::optional<std::string_view> get(std::string_view name) const noexcept {
        for (const auto& [k, v] : custom_) {
            if (k == name) {
                if (v.is_string()) return std::string_view(v.text);
                return std::nullopt;
            }
        }
        return std::nullopt;
    }

    /// A custom claim of any kind as JSON text, if present.
    [[nodiscard]] std::optional<std::string> get_json(std::string_view name) const {
        for (const auto& [k, v] : custom_) {
            if (k == name) {
                std::string out;
                json::Writer::value(out, v);
                return out;
            }
        }
        return std::nullopt;
    }

    [[nodiscard]] const std::vector<std::pair<std::string, json::Value>>& custom() const noexcept {
        return custom_;
    }

    /// Whether every identifier claim and custom claim name satisfies the
    /// identifier policy. Token::seal and Token::sign refuse claims that
    /// do not, with Error::argument; from_json refuses them with
    /// claims_malformed.
    [[nodiscard]] bool text_ok() const noexcept {
        for (const auto* id : {&iss, &sub, &aud, &jti, &cnf}) {
            if (*id && !text::identifier_ok(**id)) return false;
        }
        for (const auto& [k, v] : custom_) {
            if (!text::identifier_ok(k)) return false;
        }
        return true;
    }

    /// The JSON object: registered claims in the order iss, sub, aud, exp,
    /// nbf, iat, jti, cnf, then custom claims in insertion order.
    [[nodiscard]] std::string to_json() const { return std::string(std::string_view(to_secure_json())); }

    /// to_json in wiped memory, for claims whose cnf is a proof key.
    [[nodiscard]] SecureString to_secure_json() const {
        SecureString out;
        out.reserve(json_size());
        out += '{';
        auto name = [&out](std::string_view k) {
            if (out.size() > 1) out += ',';
            json::Writer::string(out, k);
            out += ':';
        };
        auto text = [&](std::string_view k, const std::optional<std::string>& v) {
            if (!v) return;
            name(k);
            json::Writer::string(out, *v);
        };
        auto time = [&](std::string_view k, const std::optional<Seconds>& t) {
            if (!t) return;
            char buf[Rfc3339::MAX_TEXT];
            name(k);
            json::Writer::string(out, Rfc3339::write(buf, *t));
        };
        text("iss", iss);
        text("sub", sub);
        text("aud", aud);
        time("exp", exp);
        time("nbf", nbf);
        time("iat", iat);
        text("jti", jti);
        text("cnf", cnf);
        for (const auto& [k, v] : custom_) {
            name(k);
            json::Writer::value(out, v);
        }
        out += '}';
        return out;
    }

    /// Parses a JSON object. Registered claims must be strings and the
    /// time claims valid RFC 3339; anything else is claims_malformed.
    [[nodiscard]] static Result<Claims> from_json(std::string_view text) {
        json::Value root;
        if (!json::Reader::parse(text, root) || !root.is_object()) return Failure{Error::claims_malformed};
        Claims c;
        for (auto& [k, v] : root.members) {
            if (!is_registered(k)) {
                if (c.custom_.empty()) c.custom_.reserve(root.members.size());
                c.custom_.emplace_back(std::move(k), std::move(v));
                continue;
            }
            if (!v.is_string() || !c.registered(k, v.text)) return Failure{Error::claims_malformed};
        }
        if (!c.text_ok()) return Failure{Error::claims_malformed};
        return Result<Claims>::ok(std::move(c));
    }

private:
    /// What the names, the punctuation and the times of a payload take.
    static constexpr std::size_t JSON_FRAME = 192;

    /// Room for the JSON text unless it needs many escapes or holds nested
    /// values, so that it is written without moving.
    [[nodiscard]] std::size_t json_size() const noexcept {
        std::size_t n = JSON_FRAME;
        for (const auto* s : {&iss, &sub, &aud, &jti, &cnf}) n += *s ? (*s)->size() : 0;
        for (const auto& [k, v] : custom_) n += k.size() + v.text.size() + 6;
        return n;
    }

    /// Takes the value of a registered claim; false for a time that is not
    /// an RFC 3339 timestamp.
    [[nodiscard]] bool registered(std::string_view name, std::string& value) {
        for (const auto& [k, field] : {std::pair{"iss", &iss}, {"sub", &sub}, {"aud", &aud}, {"jti", &jti}, {"cnf", &cnf}}) {
            if (name != k) continue;
            *field = std::move(value);
            return true;
        }
        return Rfc3339::parse(value, (name == "exp" ? exp : name == "nbf" ? nbf : iat).emplace());
    }

    void swap(Claims& o) noexcept {
        iss.swap(o.iss);
        sub.swap(o.sub);
        aud.swap(o.aud);
        exp.swap(o.exp);
        nbf.swap(o.nbf);
        iat.swap(o.iat);
        jti.swap(o.jti);
        cnf.swap(o.cnf);
        custom_.swap(o.custom_);
    }

    void put(std::string_view name, json::Value v) {
        for (auto& [k, existing] : custom_) {
            if (k == name) { existing = std::move(v); return; }
        }
        custom_.emplace_back(std::string(name), std::move(v));
    }

    std::vector<std::pair<std::string, json::Value>> custom_;

    friend class CompactClaims;
};

}
