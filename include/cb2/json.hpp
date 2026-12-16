#pragma once

/**
 * A minimal, strict JSON reader and writer for claims and footers.
 *
 * The reader accepts exactly RFC 8259: one value, the four JSON whitespace
 * characters only, strings with valid escapes and valid UTF-8, numbers by
 * the grammar (kept as text, never converted, so there is no coercion),
 * no duplicate member names, no trailing commas, and nesting bounded by
 * max_depth. Anything else fails. Numbers are stored as their verbatim
 * text; the claims layer only ever needs strings.
 *
 * The cost of reading is near linear in the length of the text whatever it
 * holds: the names of a large object are compared after sorting, not each
 * with every other one.
 *
 * Claims can carry a proof key, so no copy of it may stay behind. A value
 * wipes its text when it dies, whether the parse succeeded or not; a string
 * gets its full size before it is filled, so it never moves while it grows;
 * and the writer appends to any string type, SecureString included.
 */

#include "detail/secure.hpp"
#include "text.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cb2::json {

struct Value {
    enum class Kind : uint8_t { null, boolean, number, string, array, object };
    Kind kind = Kind::null;
    bool b = false;
    std::string text;
    std::vector<Value> items;
    std::vector<std::pair<std::string, Value>> members;

    Value() = default;
    Value(const Value&) = default;
    Value(Value&&) noexcept = default;
    Value& operator=(Value o) noexcept {
        kind = o.kind;
        b = o.b;
        text.swap(o.text);
        items.swap(o.items);
        members.swap(o.members);
        return *this;
    }
    ~Value() { detail::wipe(text.data(), text.size()); }

    [[nodiscard]] const Value* get(std::string_view key) const noexcept {
        for (const auto& [k, v] : members) if (k == key) return &v;
        return nullptr;
    }
    [[nodiscard]] bool is_string() const noexcept { return kind == Kind::string; }
    [[nodiscard]] bool is_object() const noexcept { return kind == Kind::object; }
};

inline constexpr std::size_t DEFAULT_MAX_DEPTH = 16;

class Reader {
public:
    [[nodiscard]] static bool parse(std::string_view in, Value& out,
                                    std::size_t max_depth = DEFAULT_MAX_DEPTH) {
        Reader r{in, 0, max_depth};
        r.ws();
        if (!r.value(out, 0)) return false;
        r.ws();
        return r.i == in.size();
    }

private:
    Reader(std::string_view text, std::size_t pos, std::size_t depth) noexcept
        : in(text), i(pos), max_depth(depth) {}

    /// Up to this many members, each new name is compared with the ones
    /// before it; past it, the names are sorted once the object ends.
    static constexpr std::size_t FEW_MEMBERS = 16;

    /// Room the outermost object gets at once: the claims of most tokens.
    static constexpr std::size_t TYPICAL_MEMBERS = 8;

    std::string_view in;
    std::size_t i;
    std::size_t max_depth;

    [[nodiscard]] bool at_end() const noexcept { return i >= in.size(); }
    [[nodiscard]] char peek() const noexcept { return in[i]; }

    void ws() noexcept {
        while (!at_end() && (in[i] == ' ' || in[i] == '\t' || in[i] == '\n' || in[i] == '\r')) ++i;
    }

    [[nodiscard]] bool literal(std::string_view word) noexcept {
        if (in.substr(i, word.size()) != word) return false;
        i += word.size();
        return true;
    }

    [[nodiscard]] bool value(Value& v, std::size_t depth) {
        if (at_end()) return false;
        switch (peek()) {
            case '{': return object(v, depth);
            case '[': return array(v, depth);
            case '"': v.kind = Value::Kind::string; return string(v.text);
            case 't': v.kind = Value::Kind::boolean; v.b = true; return literal("true");
            case 'f': v.kind = Value::Kind::boolean; v.b = false; return literal("false");
            case 'n': v.kind = Value::Kind::null; return literal("null");
            default: v.kind = Value::Kind::number; return number(v.text);
        }
    }

    [[nodiscard]] static bool unique_names(const Value& v) {
        if (v.members.size() <= FEW_MEMBERS) return true;
        std::vector<std::string_view> names;
        names.reserve(v.members.size());
        for (const auto& [k, m] : v.members) names.push_back(k);
        std::make_heap(names.begin(), names.end());
        std::sort_heap(names.begin(), names.end());
        return std::adjacent_find(names.begin(), names.end()) == names.end();
    }

    [[nodiscard]] bool object(Value& v, std::size_t depth) {
        if (depth >= max_depth) return false;
        v.kind = Value::Kind::object;
        ++i;
        ws();
        if (!at_end() && peek() == '}') { ++i; return true; }
        if (depth == 0) v.members.reserve(TYPICAL_MEMBERS);
        for (;;) {
            ws();
            std::string key;
            if (at_end() || peek() != '"' || !string(key)) return false;
            if (v.members.size() < FEW_MEMBERS && v.get(key) != nullptr) return false;
            ws();
            if (at_end() || peek() != ':') return false;
            ++i;
            ws();
            Value member;
            if (!value(member, depth + 1)) return false;
            v.members.emplace_back(std::move(key), std::move(member));
            ws();
            if (at_end()) return false;
            if (peek() == ',') { ++i; continue; }
            if (peek() == '}') { ++i; return unique_names(v); }
            return false;
        }
    }

    [[nodiscard]] bool array(Value& v, std::size_t depth) {
        if (depth >= max_depth) return false;
        v.kind = Value::Kind::array;
        ++i;
        ws();
        if (!at_end() && peek() == ']') { ++i; return true; }
        for (;;) {
            ws();
            Value item;
            if (!value(item, depth + 1)) return false;
            v.items.push_back(std::move(item));
            ws();
            if (at_end()) return false;
            if (peek() == ',') { ++i; continue; }
            if (peek() == ']') { ++i; return true; }
            return false;
        }
    }

    [[nodiscard]] static int hexval(char c) noexcept {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    }

    [[nodiscard]] bool hex4(unsigned& cp) noexcept {
        if (i + 4 > in.size()) return false;
        cp = 0;
        for (int k = 0; k < 4; ++k) {
            const int h = hexval(in[i + static_cast<std::size_t>(k)]);
            if (h < 0) return false;
            cp = cp << 4 | static_cast<unsigned>(h);
        }
        i += 4;
        return true;
    }

    static void put_utf8(std::string& o, unsigned cp) {
        if (cp < 0x80) { o += static_cast<char>(cp); return; }
        if (cp < 0x800) {
            o += static_cast<char>(0xC0 | (cp >> 6));
            o += static_cast<char>(0x80 | (cp & 0x3F));
            return;
        }
        if (cp < 0x10000) {
            o += static_cast<char>(0xE0 | (cp >> 12));
            o += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
            o += static_cast<char>(0x80 | (cp & 0x3F));
            return;
        }
        o += static_cast<char>(0xF0 | (cp >> 18));
        o += static_cast<char>(0x80 | ((cp >> 12) & 0x3F));
        o += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
        o += static_cast<char>(0x80 | (cp & 0x3F));
    }

    [[nodiscard]] bool escape(std::string& o) {
        if (at_end()) return false;
        const char e = in[i++];
        switch (e) {
            case '"': o += '"'; return true;
            case '\\': o += '\\'; return true;
            case '/': o += '/'; return true;
            case 'b': o += '\b'; return true;
            case 'f': o += '\f'; return true;
            case 'n': o += '\n'; return true;
            case 'r': o += '\r'; return true;
            case 't': o += '\t'; return true;
            case 'u': break;
            default: return false;
        }
        unsigned cp = 0;
        if (!hex4(cp)) return false;
        if (cp >= 0xDC00 && cp <= 0xDFFF) return false;
        if (cp >= 0xD800 && cp <= 0xDBFF) {
            if (in.substr(i, 2) != "\\u") return false;
            i += 2;
            unsigned lo = 0;
            if (!hex4(lo) || lo < 0xDC00 || lo > 0xDFFF) return false;
            cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
        }
        put_utf8(o, cp);
        return true;
    }

    [[nodiscard]] bool utf8_sequence(std::string& o) {
        const std::size_t start = i;
        unsigned cp = 0;
        if (!text::decode(in, i, cp)) return false;
        o.append(in.data() + start, i - start);
        return true;
    }

    /// The bytes up to the closing quote, at least what the string decodes to.
    [[nodiscard]] std::size_t string_extent() const noexcept {
        std::size_t k = i;
        while (k < in.size() && in[k] != '"') k += in[k] == '\\' ? 2U : 1U;
        return std::min(k, in.size()) - i;
    }

    [[nodiscard]] bool string(std::string& o) {
        ++i;
        o.reserve(string_extent());
        for (;;) {
            if (at_end()) return false;
            const auto c = static_cast<unsigned char>(in[i]);
            if (c == '"') { ++i; return true; }
            if (c == '\\') { ++i; if (!escape(o)) return false; continue; }
            if (c < 0x20) return false;
            if (c < 0x80) { plain_run(o); continue; }
            if (!utf8_sequence(o)) return false;
        }
    }

    /// Appends the run of ASCII bytes at i that need no handling (0x20 to
    /// 0x7F except the quote and the backslash) in one step.
    void plain_run(std::string& o) {
        const std::size_t start = i;
        while (!at_end()) {
            const auto c = static_cast<unsigned char>(in[i]);
            if (c < 0x20 || c > 0x7F || c == '"' || c == '\\') break;
            ++i;
        }
        o.append(in.data() + start, i - start);
    }

    [[nodiscard]] bool digits(std::size_t& n) noexcept {
        const std::size_t start = i;
        while (!at_end() && peek() >= '0' && peek() <= '9') ++i;
        n = i - start;
        return n != 0;
    }

    [[nodiscard]] bool number(std::string& o) {
        const std::size_t start = i;
        if (!at_end() && peek() == '-') ++i;
        if (at_end()) return false;
        if (peek() == '0') {
            ++i;
        } else {
            std::size_t n = 0;
            if (peek() < '1' || peek() > '9' || !digits(n)) return false;
        }
        if (!at_end() && peek() == '.') {
            ++i;
            std::size_t n = 0;
            if (!digits(n)) return false;
        }
        if (!at_end() && (peek() == 'e' || peek() == 'E')) {
            ++i;
            if (!at_end() && (peek() == '+' || peek() == '-')) ++i;
            std::size_t n = 0;
            if (!digits(n)) return false;
        }
        o.assign(in.data() + start, i - start);
        return true;
    }
};

class Writer {
public:
    template <class Str>
    static void string(Str& out, std::string_view s) {
        static constexpr char HEX[] = "0123456789abcdef";
        out += '"';
        std::size_t run = 0;
        for (std::size_t k = 0; k < s.size(); ++k) {
            const auto c = static_cast<unsigned char>(s[k]);
            if (c >= 0x20 && c != '"' && c != '\\') continue;
            out.append(s.data() + run, k - run);
            run = k + 1;
            switch (c) {
                case '"': out += "\\\""; break;
                case '\\': out += "\\\\"; break;
                case '\b': out += "\\b"; break;
                case '\f': out += "\\f"; break;
                case '\n': out += "\\n"; break;
                case '\r': out += "\\r"; break;
                case '\t': out += "\\t"; break;
                default:
                    out += "\\u00";
                    out += HEX[c >> 4];
                    out += HEX[c & 15];
            }
        }
        out.append(s.data() + run, s.size() - run);
        out += '"';
    }

    template <class Str>
    static void value(Str& out, const Value& v) {
        switch (v.kind) {
            case Value::Kind::null: out += "null"; return;
            case Value::Kind::boolean: out += v.b ? "true" : "false"; return;
            case Value::Kind::number: out += v.text; return;
            case Value::Kind::string: string(out, v.text); return;
            case Value::Kind::array: {
                out += '[';
                bool first = true;
                for (const auto& item : v.items) {
                    if (!first) out += ',';
                    first = false;
                    value(out, item);
                }
                out += ']';
                return;
            }
            case Value::Kind::object: {
                out += '{';
                bool first = true;
                for (const auto& [k, m] : v.members) {
                    if (!first) out += ',';
                    first = false;
                    string(out, k);
                    out += ':';
                    value(out, m);
                }
                out += '}';
                return;
            }
        }
    }
};

}
