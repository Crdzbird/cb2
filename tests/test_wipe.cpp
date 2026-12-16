/**
 * What the library leaves in freed memory. The allocation functions of the
 * test program are replaced by ones that can look for a text in every
 * block as it is released, so a test can assert that a proof key carried
 * by the claims of a token never outlives the call in the heap.
 */

#include "test_runner.hpp"
#include "test_util.hpp"

#include <cstddef>
#include <cstdlib>
#include <new>
#include <string>
#include <string_view>

using cb2::Claims;
using cb2::CompactToken;
using cb2::LocalKey;
using cb2::Token;

namespace {

constexpr std::size_t PREFIX = alignof(std::max_align_t) < 16 ? 16 : alignof(std::max_align_t);

std::string_view watched;
int leaks = 0;

void* take(std::size_t n) {
    auto* block = static_cast<unsigned char*>(std::malloc(n + PREFIX));
    if (block == nullptr) throw std::bad_alloc();
    std::memcpy(block, &n, sizeof n);
    return block + PREFIX;
}

void give(void* p) noexcept {
    if (p == nullptr) return;
    auto* block = static_cast<unsigned char*>(p) - PREFIX;
    std::size_t n = 0;
    std::memcpy(&n, block, sizeof n);
    for (std::size_t i = 0; !watched.empty() && i + watched.size() <= n; ++i) {
        if (std::memcmp(block + PREFIX + i, watched.data(), watched.size()) != 0) continue;
        ++leaks;
        break;
    }
    std::free(block);
}

/// Counts the blocks released with text in them while it is alive.
class Watch {
public:
    explicit Watch(std::string_view text) {
        leaks = 0;
        watched = text;
    }
    ~Watch() { watched = {}; }
    Watch(const Watch&) = delete;
    Watch& operator=(const Watch&) = delete;
    [[nodiscard]] int count() const noexcept { return leaks; }
};

constexpr std::string_view PROOF_KEY = "kcb2.local.cHd-hYyTmqGor7a9xMvS2eDn7vX8AwoRGB8mLTQ7QkE";

Claims bound_claims() {
    Claims c;
    c.iss = "https://issuer.example";
    c.aud = "api";
    c.exp = 4070908800;
    c.cnf = std::string(PROOF_KEY);
    return c;
}

}

void* operator new(std::size_t n) { return take(n); }
void* operator new[](std::size_t n) { return take(n); }
void operator delete(void* p) noexcept { give(p); }
void operator delete[](void* p) noexcept { give(p); }
void operator delete(void* p, std::size_t) noexcept { give(p); }
void operator delete[](void* p, std::size_t) noexcept { give(p); }

TEST_CASE("wipe/the watch sees a text left in a freed block") {
    Watch w(PROOF_KEY);
    { const std::string s(PROOF_KEY); CHECK(s.size() == PROOF_KEY.size()); }
    CHECK(w.count() == 1);
}

TEST_CASE("wipe/sealing and opening claims leave no proof key in freed memory") {
    auto key = LocalKey::generate();
    REQUIRE(key.is_ok());
    const auto rules = tu::lenient(1700000000).ignore_sender_constraint();
    Watch w(PROOF_KEY);
    {
        const Claims c = bound_claims();
        auto token = Token::seal(key.value(), c);
        REQUIRE(token.is_ok());
        auto opened = Token::open(token.value(), key.value(), rules);
        REQUIRE(opened.is_ok());
        REQUIRE(opened.value().cnf.has_value());
        CHECK(*opened.value().cnf == PROOF_KEY);
        const cb2::SecureString json = opened.value().to_secure_json();
        CHECK(std::string_view(json.data(), json.size()).find(PROOF_KEY) != std::string_view::npos);
    }
    CHECK(w.count() == 0);
}

TEST_CASE("wipe/refused claims leave no proof key in freed memory") {
    const std::string cnf = "\"cnf\":\"" + std::string(PROOF_KEY) + "\"";
    const std::string escaped = "\"cnf\":\"" + std::string(PROOF_KEY) + "\\u0041\\n\"";
    const std::string refused[] = {
        "{\"exp\":4070908800," + cnf + "}", "{" + cnf + ",\"iss\":1}", "{" + cnf + ",\"exp\":\"tomorrow\"}",
        "{" + cnf + "} x", "{" + cnf + "," + cnf + "}", "{\"list\":[{" + cnf + "}],\"iss\":1}", "{" + escaped + "}",
    };
    for (const auto& text : refused) {
        Watch w(PROOF_KEY);
        CHECK(Claims::from_json(text).is_err());
        CHECK(w.count() == 0);
    }
}

TEST_CASE("wipe/a compact token leaves no proof key in freed memory") {
    auto key = LocalKey::generate();
    REQUIRE(key.is_ok());
    const auto rules = tu::lenient(1700000000).ignore_sender_constraint();
    Watch w(PROOF_KEY);
    {
        const Claims c = bound_claims();
        auto token = CompactToken::seal(key.value(), c);
        REQUIRE(token.is_ok());
        auto opened = CompactToken::open(token.value(), key.value(), rules);
        REQUIRE(opened.is_ok());
        const Claims moved = std::move(opened).value();
        CHECK(moved.cnf.has_value());
    }
    CHECK(w.count() == 0);
}

TEST_CASE("wipe/replacing the claims of a bound token wipes the key they held") {
    Watch w(PROOF_KEY);
    {
        Claims c = bound_claims();
        c = Claims();
        Claims d = bound_claims();
        const Claims copy = d;
        d = copy;
        CHECK(d.cnf == copy.cnf);
    }
    CHECK(w.count() == 0);
}
