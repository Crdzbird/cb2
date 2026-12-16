#pragma once

/**
 * Times as the claims layer keeps them, Unix seconds, and as cb2 tokens
 * write them, RFC 3339 timestamps.
 */

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>

namespace cb2 {

/// Unix time in seconds.
using Seconds = int64_t;

/// RFC 3339 timestamps, as PASETO's registered time claims use them.
/// Accepted: YYYY-MM-DDTHH:MM:SS[.fraction](Z|+HH:MM|-HH:MM), with T and
/// Z in either case. Produced: YYYY-MM-DDTHH:MM:SS+00:00.
class Rfc3339 {
public:
    /// 0000-01-01T00:00:00Z and 9999-12-31T23:59:59Z, the first and the last
    /// instant a timestamp can name.
    static constexpr Seconds MIN = -62167219200;
    static constexpr Seconds MAX = 253402300799;

    /// The most characters write() needs, which a year far outside MIN and
    /// MAX takes.
    static constexpr std::size_t MAX_TEXT = 40;

    [[nodiscard]] static bool parse(std::string_view s, Seconds& out) noexcept {
        if (s.size() < 20) return false;
        int64_t year = 0, mon = 0, day = 0, hour = 0, min = 0, sec = 0;
        if (!num(s, 0, 4, year) || s[4] != '-' || !num(s, 5, 2, mon) || s[7] != '-' ||
            !num(s, 8, 2, day) || (s[10] != 'T' && s[10] != 't') || !num(s, 11, 2, hour) ||
            s[13] != ':' || !num(s, 14, 2, min) || s[16] != ':' || !num(s, 17, 2, sec))
            return false;
        std::size_t i = 19;
        if (s[i] == '.') {
            const std::size_t start = ++i;
            while (i < s.size() && s[i] >= '0' && s[i] <= '9') ++i;
            if (i == start) return false;
        }
        int64_t offset = 0;
        if (!zone(s.substr(i), offset)) return false;
        if (mon < 1 || mon > 12 || day < 1 || day > days_in(year, mon) || hour > 23 || min > 59 ||
            sec > 60)
            return false;
        out = days_from_civil(year, mon, day) * 86400 + hour * 3600 + min * 60 + sec - offset;
        return true;
    }

    [[nodiscard]] static std::string format(Seconds t) {
        char buf[MAX_TEXT];
        return std::string(write(buf, t));
    }

    /// Writes the timestamp of t into buf and returns the part it took.
    [[nodiscard]] static std::string_view write(std::span<char, MAX_TEXT> buf, Seconds t) noexcept {
        int64_t days = t / 86400;
        int64_t rem = t % 86400;
        if (rem < 0) { rem += 86400; --days; }
        int64_t y = 0, m = 0, d = 0;
        civil_from_days(days, y, m, d);
        const struct {
            int64_t value;
            int width;
            char next;
        } fields[] = {{y, 4, '-'}, {m, 2, '-'}, {d, 2, 'T'}, {rem / 3600, 2, ':'}, {rem % 3600 / 60, 2, ':'}, {rem % 60, 2, '+'}};
        char* p = buf.data();
        for (const auto& f : fields) p = put(p, f.value, f.width, f.next);
        static constexpr std::string_view UTC = "00:00";
        return {buf.data(), static_cast<std::size_t>(std::copy(UTC.begin(), UTC.end(), p) - buf.data())};
    }

private:
    /// Writes v with at least width characters, zeros in front, and then
    /// the character that follows it.
    [[nodiscard]] static char* put(char* p, int64_t v, int width, char next) noexcept {
        if (v < 0) {
            *p++ = '-';
            v = -v;
            --width;
        }
        char digits[20];
        int n = 0;
        for (; v != 0 || n < width; v /= 10) digits[n++] = static_cast<char>('0' + v % 10);
        while (n > 0) *p++ = digits[--n];
        *p++ = next;
        return p;
    }

    [[nodiscard]] static bool num(std::string_view s, std::size_t at, std::size_t len,
                                  int64_t& v) noexcept {
        if (at + len > s.size()) return false;
        v = 0;
        for (std::size_t k = 0; k < len; ++k) {
            const char c = s[at + k];
            if (c < '0' || c > '9') return false;
            v = v * 10 + (c - '0');
        }
        return true;
    }

    /// The zone that ends a timestamp, as seconds east of UTC.
    [[nodiscard]] static bool zone(std::string_view z, int64_t& offset) noexcept {
        if (z == "Z" || z == "z") return true;
        int64_t h = 0, m = 0;
        if (z.size() != 6 || (z[0] != '+' && z[0] != '-') || !num(z, 1, 2, h) || z[3] != ':' || !num(z, 4, 2, m) ||
            h > 23 || m > 59)
            return false;
        offset = (h * 60 + m) * 60 * (z[0] == '-' ? -1 : 1);
        return true;
    }

    [[nodiscard]] static bool leap(int64_t y) noexcept {
        return (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    }

    [[nodiscard]] static int64_t days_in(int64_t y, int64_t m) noexcept {
        static constexpr int64_t D[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
        return m == 2 && leap(y) ? 29 : D[m - 1];
    }

    [[nodiscard]] static int64_t days_from_civil(int64_t y, int64_t m, int64_t d) noexcept {
        y -= m <= 2;
        const int64_t era = (y >= 0 ? y : y - 399) / 400;
        const int64_t yoe = y - era * 400;
        const int64_t doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
        const int64_t doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        return era * 146097 + doe - 719468;
    }

    static void civil_from_days(int64_t z, int64_t& y, int64_t& m, int64_t& d) noexcept {
        z += 719468;
        const int64_t era = (z >= 0 ? z : z - 146096) / 146097;
        const int64_t doe = z - era * 146097;
        const int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
        y = yoe + era * 400;
        const int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        const int64_t mp = (5 * doy + 2) / 153;
        d = doy - (153 * mp + 2) / 5 + 1;
        m = mp + (mp < 10 ? 3 : -9);
        y += m <= 2;
    }
};

}
