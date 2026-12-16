/**
 * The C ABI's own functions: versions, error names and the release of
 * results.
 */

#include "support.hpp"

#define CB2_C_STR2(x) #x
#define CB2_C_STR(x) CB2_C_STR2(x)
static_assert(cb2::VERSION == CB2_C_STR(CB2_C_VERSION_MAJOR) "." CB2_C_STR(CB2_C_VERSION_MINOR) "." CB2_C_STR(CB2_C_VERSION_PATCH),
              "the version in cb2_c.h must match cb2::VERSION");
#undef CB2_C_STR
#undef CB2_C_STR2

extern "C" {

const char* cb2_version(void) { return cb2::VERSION.data(); }

int cb2_abi_version(void) { return CB2_C_ABI_VERSION; }

int cb2_has_public(void) { return cb2_public_key::available ? 1 : 0; }

int cb2_has_seal(void) { return cb2_recipient_key::available ? 1 : 0; }

const char* cb2_error_name(int code) {
    if (code == CB2_OK) return "ok";
    if (code < 1 || code > CB2_PROOF_REPLAYED) return "unknown";
    return cb2::error_name(static_cast<cb2::Error>(code - 1));
}

void cb2_free(void* p) { std::free(p); }

void cb2_free_secret(char* s) {
    if (s != nullptr) cb2_free_wiped(s, std::strlen(s));
}

void cb2_free_wiped(void* p, size_t len) {
    if (p == nullptr) return;
    cb2::detail::wipe(p, len);
    std::free(p);
}

}
