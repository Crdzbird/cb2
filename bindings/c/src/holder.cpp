/**
 * The C ABI's holder proofs.
 */

#include "support.hpp"

namespace {

constexpr auto proof_local = [](const auto& key, const auto&... rest) {
    return cb2_c::Api<decltype(key)>::HolderProof::make_local(key, rest...);
};
constexpr auto proof_public = [](const auto& key, const auto&... rest) {
    return cb2_c::Api<decltype(key)>::HolderProof::make(key, rest...);
};

/// What a proof is made for; a nonce only when the server handed one out.
struct ProofFor {
    std::string_view method;
    std::string_view target;
    std::optional<std::string_view> nonce;
    std::string_view access_token;
    std::string_view jti;
    int64_t now;
    int64_t lifetime;
};

std::optional<std::string_view> nonce_of(const char* nonce, std::size_t len) noexcept {
    if (nonce == nullptr) return std::nullopt;
    return cb2_c::text_of(nonce, len);
}

/// Has make issue the proof under key.
template <class Handle, class Make>
int prove(const Handle* key, const ProofFor& p, char** out_proof, std::size_t* out_len, Make&& make) noexcept {
    if constexpr (!Handle::available) return CB2_UNAVAILABLE;
    else return cb2_c::guarded([&]() -> int {
        if (cb2_c::any_null(key, out_proof)) return CB2_ARGUMENT;
        cb2::HolderRequest request{std::string(p.method), std::string(p.target), std::nullopt};
        if (p.nonce) request.nonce = std::string(*p.nonce);
        return cb2_c::give_text(make(key->key, request, p.access_token, p.jti, p.now, p.lifetime), out_proof, out_len);
    });
}

}

extern "C" {

int cb2_holder_prove(const cb2_secret_key* client, const char* htm, size_t htm_len, const char* htu, size_t htu_len,
                     const char* nonce, size_t nonce_len, const char* access_token, size_t access_len,
                     const char* jti, size_t jti_len, int64_t now, int64_t lifetime, char** out_proof, size_t* out_len) {
    return prove(client,
                 {cb2_c::text_of(htm, htm_len), cb2_c::text_of(htu, htu_len), nonce_of(nonce, nonce_len),
                  cb2_c::text_of(access_token, access_len), cb2_c::text_of(jti, jti_len), now, lifetime},
                 out_proof, out_len, proof_public);
}

int cb2_holder_prove_local(const cb2_local_key* proof_key, const char* htm, size_t htm_len, const char* htu,
                           size_t htu_len, const char* nonce, size_t nonce_len, const char* access_token,
                           size_t access_len, const char* jti, size_t jti_len, int64_t now, int64_t lifetime,
                           char** out_proof, size_t* out_len) {
    return prove(proof_key,
                 {cb2_c::text_of(htm, htm_len), cb2_c::text_of(htu, htu_len), nonce_of(nonce, nonce_len),
                  cb2_c::text_of(access_token, access_len), cb2_c::text_of(jti, jti_len), now, lifetime},
                 out_proof, out_len, proof_local);
}

int cb2_holder_normalize_target(const char* uri, size_t len, char** out) {
    return cb2_c::guarded([&]() -> int {
        const auto target = cb2::Holder::normalize_target(cb2_c::text_of(uri, len));
        if (!target) return CB2_ARGUMENT;
        return cb2_c::give_text(*target, out, nullptr);
    });
}

}
