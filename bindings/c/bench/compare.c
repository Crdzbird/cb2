/*
 * compare: two builds of libcb2_c against each other, in one process.
 *
 * Each row times one call of both builds on the same input. The rounds
 * alternate between the two, and the order swaps every time, so that
 * whatever else the machine does weighs on both alike. A row gives the
 * median of each build and the median of the ratios of neighbouring
 * rounds. Tokens made by one build are opened by the other first, so a row
 * also shows that the two understand each other.
 *
 * usage: compare <old library> <new library>, see compare.sh
 */
#define _POSIX_C_SOURCE 200809L

#include <cb2_c.h>

#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define ROUNDS 301
#define ROUND_NS 1e6
#define WARMUP_ROUNDS 50
#define LARGE 65536

#define FUNCTIONS(X)                                                                                                 \
    X(cb2_version) X(cb2_free) X(cb2_local_key_from_bytes) X(cb2_local_key_free)                                     \
    X(cb2_secret_key_to_paserk) X(cb2_secret_key_generate) X(cb2_secret_key_from_paserk) X(cb2_secret_key_free)      \
    X(cb2_secret_key_public_key) X(cb2_public_key_free) X(cb2_token_seal) X(cb2_token_open) X(cb2_token_sign)        \
    X(cb2_token_verify) X(cb2_compact_seal) X(cb2_compact_open) X(cb2_compact_sign) X(cb2_compact_verify)            \
    X(cb2_local_seal) X(cb2_local_open) X(cb2_holder_prove_local) X(cb2_recipient_key_generate)                      \
    X(cb2_recipient_key_to_paserk) X(cb2_recipient_key_from_paserk) X(cb2_recipient_key_public_key)                  \
    X(cb2_recipient_key_free) X(cb2_recipient_public_key_free) X(cb2_seal) X(cb2_unseal)

struct api {
#define FIELD(name) __typeof__(name)* name;
    FUNCTIONS(FIELD)
#undef FIELD
};

struct side {
    struct api api;
    cb2_local_key* local;
    cb2_secret_key* secret;
    cb2_public_key* verifier;
    cb2_recipient_key* recipient;
    cb2_recipient_public_key* recipient_public;
};

struct input {
    const char* claims;
    const char* rules;
    const uint8_t* message;
    size_t message_len;
    const char* token;
    size_t token_len;
};

typedef int (*operation)(const struct side* s, const struct input* in);
typedef int (*maker)(const struct side* s, const struct input* in, char** token);

static const char CLAIMS[] =
    "{\"iss\":\"https://issuer.example\",\"sub\":\"user-1\",\"aud\":\"api\",\"exp\":\"2099-01-01T00:00:00+00:00\","
    "\"iat\":\"2026-01-01T00:00:00+00:00\",\"jti\":\"4f1c2a9e-7b1d-4c55-9d0e-2a6b8c3f1e77\",\"scope\":\"read\"}";
static const char RULES[] = "{\"issuer\":\"https://issuer.example\",\"audience\":\"api\"}";
static uint8_t message[LARGE];

static void stop(const char* what) {
    fprintf(stderr, "compare: %s\n", what);
    exit(1);
}

static void load(struct side* s, const char* path) {
    void* library = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (library == NULL) stop(dlerror());
#define LOOK_UP(name)                                         \
    *(void**)(&s->api.name) = dlsym(library, #name);          \
    if (s->api.name == NULL) stop("the library lacks " #name);
    FUNCTIONS(LOOK_UP)
#undef LOOK_UP
}

static int make_seal(const struct side* s, const struct input* in, char** t) {
    return s->api.cb2_token_seal(s->local, in->claims, strlen(in->claims), NULL, 0, t, NULL);
}
static int make_sign(const struct side* s, const struct input* in, char** t) {
    return s->api.cb2_token_sign(s->secret, in->claims, strlen(in->claims), NULL, 0, t, NULL);
}
static int make_compact_seal(const struct side* s, const struct input* in, char** t) {
    return s->api.cb2_compact_seal(s->local, in->claims, strlen(in->claims), NULL, 0, t, NULL);
}
static int make_compact_sign(const struct side* s, const struct input* in, char** t) {
    return s->api.cb2_compact_sign(s->secret, in->claims, strlen(in->claims), NULL, 0, t, NULL);
}
static int make_raw(const struct side* s, const struct input* in, char** t) {
    return s->api.cb2_local_seal(s->local, in->message, in->message_len, NULL, 0, NULL, 0, t, NULL);
}
static int make_sealed_key(const struct side* s, const struct input* in, char** t) {
    (void)in;
    return s->api.cb2_seal(s->recipient_public, s->local, t);
}
static int make_proof(const struct side* s, const struct input* in, char** t) {
    static const char uri[] = "https://api.example/v1/me";
    return s->api.cb2_holder_prove_local(s->local, "GET", 3, uri, sizeof uri - 1, NULL, 0, in->claims,
                                         strlen(in->claims), "proof-1", 7, 1790000000, 60, t, NULL);
}

#define ISSUE(name, make)                                              \
    static int name(const struct side* s, const struct input* in) {    \
        char* token = NULL;                                            \
        int rc = make(s, in, &token);                                  \
        s->api.cb2_free(token);                                        \
        return rc;                                                     \
    }
ISSUE(do_seal, make_seal)
ISSUE(do_sign, make_sign)
ISSUE(do_compact_seal, make_compact_seal)
ISSUE(do_compact_sign, make_compact_sign)
ISSUE(do_raw_seal, make_raw)
ISSUE(do_seal_key, make_sealed_key)
ISSUE(do_proof, make_proof)

#define CHECK(name, function, key)                                                                              \
    static int name(const struct side* s, const struct input* in) {                                             \
        char* claims = NULL;                                                                                    \
        int rc = s->api.function(s->key, in->token, in->token_len, in->rules, strlen(in->rules), NULL, 0, NULL, \
                                 NULL, NULL, &claims, NULL);                                                    \
        s->api.cb2_free(claims);                                                                                \
        return rc;                                                                                              \
    }
CHECK(do_open, cb2_token_open, local)
CHECK(do_verify, cb2_token_verify, verifier)
CHECK(do_compact_open, cb2_compact_open, local)
CHECK(do_compact_verify, cb2_compact_verify, verifier)

static int do_raw_open(const struct side* s, const struct input* in) {
    uint8_t* out = NULL;
    size_t len = 0;
    int rc = s->api.cb2_local_open(s->local, in->token, in->token_len, NULL, 0, NULL, 0, 0, &out, &len);
    s->api.cb2_free(out);
    return rc;
}
static int do_unseal_key(const struct side* s, const struct input* in) {
    cb2_local_key* key = NULL;
    int rc = s->api.cb2_unseal(in->token, in->token_len, s->recipient, &key);
    s->api.cb2_local_key_free(key);
    return rc;
}

static void keys(struct side* old, struct side* fresh) {
    struct side* sides[2] = {old, fresh};
    uint8_t bytes[32];
    char* secret = NULL;
    char* recipient = NULL;
    int i;
    for (i = 0; i < 32; i++) bytes[i] = (uint8_t)(i * 37 + 11);
    if (old->api.cb2_secret_key_generate(&old->secret) != CB2_OK ||
        old->api.cb2_recipient_key_generate(&old->recipient) != CB2_OK)
        stop("no keys");
    secret = old->api.cb2_secret_key_to_paserk(old->secret);
    recipient = old->api.cb2_recipient_key_to_paserk(old->recipient);
    if (fresh->api.cb2_secret_key_from_paserk(secret, strlen(secret), &fresh->secret) != CB2_OK ||
        fresh->api.cb2_recipient_key_from_paserk(recipient, strlen(recipient), &fresh->recipient) != CB2_OK)
        stop("the new library does not read the keys of the old one");
    for (i = 0; i < 2; i++) {
        struct side* s = sides[i];
        if (s->api.cb2_local_key_from_bytes(bytes, sizeof bytes, &s->local) != CB2_OK ||
            s->api.cb2_secret_key_public_key(s->secret, &s->verifier) != CB2_OK ||
            s->api.cb2_recipient_key_public_key(s->recipient, &s->recipient_public) != CB2_OK)
            stop("no keys");
    }
    old->api.cb2_free(secret);
    old->api.cb2_free(recipient);
}

static double now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e9 + (double)ts.tv_nsec;
}

static double run(const struct side* s, operation op, const struct input* in, long calls) {
    double start = now_ns();
    long i;
    for (i = 0; i < calls; i++)
        if (op(s, in) != CB2_OK) stop("a call failed");
    return (now_ns() - start) / (double)calls / 1000.0;
}

static int by_value(const void* a, const void* b) {
    double x = *(const double*)a;
    double y = *(const double*)b;
    return (x > y) - (x < y);
}

static double median(double* values) {
    qsort(values, ROUNDS, sizeof values[0], by_value);
    return values[ROUNDS / 2];
}

static void row(const char* name, const struct side* old, const struct side* fresh, operation op,
                const struct input* in) {
    static double a[ROUNDS];
    static double b[ROUNDS];
    static double ratio[ROUNDS];
    long calls = 1;
    double before;
    double after;
    int i;
    while (run(old, op, in, calls) * (double)calls * 1000.0 < ROUND_NS) calls *= 2;
    for (i = -WARMUP_ROUNDS; i < ROUNDS; i++) {
        double x = 0;
        double y;
        if (i % 2 == 0) x = run(old, op, in, calls);
        y = run(fresh, op, in, calls);
        if (i % 2 != 0) x = run(old, op, in, calls);
        if (i < 0) continue;
        a[i] = x;
        b[i] = y;
        ratio[i] = y / x;
    }
    before = median(a);
    after = median(b);
    printf("| %s | %.2f | %.2f | %+.0f%% |\n", name, before, after, (median(ratio) - 1.0) * 100.0);
    fflush(stdout);
}

static void pair(const char* issue_name, const char* check_name, const struct side* old, const struct side* fresh,
                 maker make, operation issue, operation check, size_t message_len) {
    struct input in = {CLAIMS, RULES, message, message_len, NULL, 0};
    char* token = NULL;
    if (make(fresh, &in, &token) != CB2_OK) stop("the new library makes no token");
    in.token = token;
    in.token_len = strlen(token);
    if (check != NULL && check(old, &in) != CB2_OK) stop("the old library refuses a token of the new one");
    fresh->api.cb2_free(token);
    token = NULL;
    if (make(old, &in, &token) != CB2_OK) stop("the old library makes no token");
    in.token = token;
    in.token_len = strlen(token);
    if (check != NULL && check(fresh, &in) != CB2_OK) stop("the new library refuses a token of the old one");
    row(issue_name, old, fresh, issue, &in);
    if (check != NULL) row(check_name, old, fresh, check, &in);
    old->api.cb2_free(token);
}

int main(int argc, char** argv) {
    static struct side old;
    static struct side fresh;
    if (argc != 3) stop("usage: compare <old library> <new library>");
    load(&old, argv[1]);
    load(&fresh, argv[2]);
    keys(&old, &fresh);
    printf("cb2_c %s against %s, median of %d rounds, microseconds per call\n\n", old.api.cb2_version(),
           fresh.api.cb2_version(), ROUNDS);
    printf("| call | old | new | change in time |\n|---|--:|--:|--:|\n");
    pair("cb2.local seal", "cb2.local open", &old, &fresh, make_seal, do_seal, do_open, 0);
    pair("cb3.local seal", "cb3.local open", &old, &fresh, make_compact_seal, do_compact_seal, do_compact_open, 0);
    pair("cb2.public sign", "cb2.public verify", &old, &fresh, make_sign, do_sign, do_verify, 0);
    pair("cb3.public sign", "cb3.public verify", &old, &fresh, make_compact_sign, do_compact_sign, do_compact_verify, 0);
    pair("local holder proof", NULL, &old, &fresh, make_proof, do_proof, NULL, 0);
    pair("kcb2.seal seal", "kcb2.seal open", &old, &fresh, make_sealed_key, do_seal_key, do_unseal_key, 0);
    pair("raw seal, 1 KiB", "raw open, 1 KiB", &old, &fresh, make_raw, do_raw_seal, do_raw_open, 1024);
    pair("raw seal, 64 KiB", "raw open, 64 KiB", &old, &fresh, make_raw, do_raw_seal, do_raw_open, LARGE);
    return 0;
}
