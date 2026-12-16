#pragma once

/**
 * Secret memory helpers: a zeroizing allocator, the SecureBytes and
 * SecureString containers built on it, fixed-size wiped arrays and the
 * constant-time comparison used for every secret or key-id comparison.
 * Every primitive is libsodium's; nothing here is hand-rolled.
 *
 * declassify() is the hook of the constant-time probe (tests/ct): built
 * with CB2_CT_PROBE and run under Valgrind, the probe marks secrets
 * undefined and memcheck reports every branch on them. A verdict decided
 * in constant time and the bytes of a token about to leave the library
 * are public by construction, so the code declares them defined right
 * where they are decided. Outside the probe the hook compiles to nothing.
 */

#include <sodium.h>

#if defined(CB2_CT_PROBE) && defined(__has_include)
#if __has_include(<valgrind/memcheck.h>)
#include <valgrind/memcheck.h>
#define CB2_CT_HAVE_MEMCHECK 1
#endif
#endif

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <initializer_list>
#include <new>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cb2 {

/// Allocator that wipes every block with sodium_memzero before freeing it.
template <class T>
struct ZeroizingAllocator {
    using value_type = T;
    ZeroizingAllocator() noexcept = default;
    template <class U>
    ZeroizingAllocator(const ZeroizingAllocator<U>&) noexcept {}
    [[nodiscard]] T* allocate(std::size_t n) {
        if (n > static_cast<std::size_t>(-1) / sizeof(T)) throw std::bad_alloc();
        return static_cast<T*>(::operator new(n * sizeof(T)));
    }
    void deallocate(T* p, std::size_t n) noexcept {
        sodium_memzero(p, n * sizeof(T));
        ::operator delete(p);
    }
    template <class U>
    bool operator==(const ZeroizingAllocator<U>&) const noexcept { return true; }
    template <class U>
    bool operator!=(const ZeroizingAllocator<U>&) const noexcept { return false; }
};

/// Bytes that are wiped when freed. Used for plaintexts and secret keys.
using SecureBytes = std::vector<uint8_t, ZeroizingAllocator<uint8_t>>;

/// Text that is wiped when freed. Used for the PASERK form of secret keys.
using SecureString = std::basic_string<char, std::char_traits<char>, ZeroizingAllocator<char>>;

namespace detail {

/// Wipes n bytes at p.
inline void wipe(void* p, std::size_t n) noexcept { sodium_memzero(p, n); }

/// Declares n bytes at p public for the constant-time probe: a verdict
/// already decided in constant time, or output that leaves the library.
inline void declassify(const void* p, std::size_t n) noexcept {
#ifdef CB2_CT_HAVE_MEMCHECK
    (void)VALGRIND_MAKE_MEM_DEFINED(p, n);
#else
    (void)p;
    (void)n;
#endif
}

/// Keeps n bytes at p out of swap and, where the platform allows, out of
/// core dumps. Best effort: a platform or a limit that refuses is
/// ignored, and the memory is wiped on release either way. The system
/// locks whole pages and does not count locks, so releasing one block can
/// also unlock another that shares its page.
inline void lock(void* p, std::size_t n) noexcept { (void)sodium_mlock(p, n); }

/// Wipes n bytes at p and releases the lock taken by lock().
inline void unlock(void* p, std::size_t n) noexcept {
    if (sodium_munlock(p, n) != 0) sodium_memzero(p, n);
}

/// Initialises libsodium once; returns false if the library cannot start.
[[nodiscard]] inline bool ensure_sodium() noexcept {
    static const bool ok = sodium_init() >= 0;
    return ok;
}

/// A fixed-size byte array wiped on destruction and never copied.
template <std::size_t N>
struct SecureArray {
    uint8_t v[N];
    SecureArray() noexcept : v{} {}
    SecureArray(const SecureArray&) = delete;
    SecureArray& operator=(const SecureArray&) = delete;
    ~SecureArray() { wipe(v, N); }
};

/// N secret bytes in one locked heap block that keeps its address for life:
/// moving the owner moves only the pointer, so no unlocked copy appears and
/// nothing is left behind. The block is wiped and unlocked when it dies.
template <std::size_t N>
class LockedBlock {
public:
    LockedBlock() : p_(new uint8_t[N]{}) { lock(p_, N); }
    LockedBlock(LockedBlock&& o) noexcept : p_(std::exchange(o.p_, nullptr)) {}
    LockedBlock& operator=(LockedBlock&& o) noexcept {
        if (this == &o) return *this;
        release();
        p_ = std::exchange(o.p_, nullptr);
        return *this;
    }
    ~LockedBlock() { release(); }
    LockedBlock(const LockedBlock&) = delete;
    LockedBlock& operator=(const LockedBlock&) = delete;

    [[nodiscard]] uint8_t* data() noexcept { return p_; }
    [[nodiscard]] const uint8_t* data() const noexcept { return p_; }
    [[nodiscard]] std::span<const uint8_t> bytes() const noexcept { return {p_, p_ == nullptr ? 0 : N}; }

private:
    void release() noexcept {
        if (p_ == nullptr) return;
        unlock(p_, N);
        delete[] p_;
    }

    uint8_t* p_;
};

/// Constant-time equality of two byte strings. The lengths are compared in
/// the open, which is acceptable only when both lengths are public, as they
/// are for footers, key ids and claim strings whose length the token
/// already reveals.
[[nodiscard]] inline bool ct_equal(std::span<const uint8_t> a, std::span<const uint8_t> b) noexcept {
    if (a.size() != b.size()) return false;
    if (a.empty()) return true;
    return sodium_memcmp(a.data(), b.data(), a.size()) == 0;
}

[[nodiscard]] inline bool ct_equal(std::string_view a, std::string_view b) noexcept {
    return ct_equal({reinterpret_cast<const uint8_t*>(a.data()), a.size()},
                    {reinterpret_cast<const uint8_t*>(b.data()), b.size()});
}

[[nodiscard]] inline std::span<const uint8_t> as_bytes(std::string_view s) noexcept {
    return {reinterpret_cast<const uint8_t*>(s.data()), s.size()};
}

/// The bytes of a string as a region to write to.
[[nodiscard]] inline std::span<uint8_t> writable(std::string& s) noexcept {
    return {reinterpret_cast<uint8_t*>(s.data()), s.size()};
}

[[nodiscard]] inline std::string_view as_text(std::span<const uint8_t> b) noexcept {
    return {reinterpret_cast<const char*>(b.data()), b.size()};
}

[[nodiscard]] inline bool overlaps(std::span<const uint8_t> a, std::span<const uint8_t> b) noexcept {
    if (a.empty() || b.empty()) return false;
    const auto a0 = reinterpret_cast<std::uintptr_t>(a.data());
    const auto b0 = reinterpret_cast<std::uintptr_t>(b.data());
    return a0 < b0 + b.size() && b0 < a0 + a.size();
}

/// Whether out shares no byte with any of the inputs.
[[nodiscard]] inline bool disjoint(std::span<const uint8_t> out,
                                   std::initializer_list<std::span<const uint8_t>> inputs) noexcept {
    for (const auto in : inputs) if (overlaps(out, in)) return false;
    return true;
}

}

}
