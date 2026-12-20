/* Tokens, proofs and keys on their way. */
#include "cb2_php.h"

#include <time.h>

#define TEXT_OF(string) ZSTR_VAL(string), ZSTR_LEN(string)
#define BYTES_OF(string) (const uint8_t*)ZSTR_VAL(string), ZSTR_LEN(string)

/* The implicit assertion, which is empty when it was left out. */
#define BOUND_OF(string) \
    ((string) == NULL ? NULL : (const uint8_t*)ZSTR_VAL(string)), ((string) == NULL ? 0 : ZSTR_LEN(string))

static const cb2_claim_table* table_of(zval* table) {
    return table == NULL ? NULL : cb2_handle(table);
}

/* Makes a token of claims, with or without a claim table. */
#define MAKE(Class, method, name, parameters, optional, call)              \
    ZEND_METHOD(Class, method) {                                           \
        zval* object;                                                      \
        zval* table = NULL;                                                \
        HashTable* claims;                                                 \
        zend_string* bound = NULL;                                         \
        zend_string* json;                                                 \
        cb2_##name* key;                                                   \
        char* token = NULL;                                                \
        int code;                                                          \
        ZEND_PARSE_PARAMETERS_START(2, parameters)                         \
            Z_PARAM_OBJECT_OF_CLASS(object, cb2_ce_##name)                 \
            Z_PARAM_ARRAY_HT(claims)                                       \
            Z_PARAM_OPTIONAL                                               \
            Z_PARAM_STR(bound)                                             \
            optional                                                       \
        ZEND_PARSE_PARAMETERS_END();                                       \
        if ((key = cb2_handle(object)) == NULL) RETURN_THROWS();           \
        if ((json = cb2_claims_json(claims)) == NULL) RETURN_THROWS();     \
        (void)table;                                                       \
        code = call;                                                       \
        cb2_release_secret(json);                                          \
        cb2_return_text(return_value, code, token);                        \
    }

/* Opens a token under rules, with or without a claim table. */
#define OPEN(Class, method, name, parameters, optional, call)              \
    ZEND_METHOD(Class, method) {                                           \
        zval* object;                                                      \
        zval* rules;                                                       \
        zval* table = NULL;                                                \
        zend_string* token;                                                \
        zend_string* bound = NULL;                                         \
        cb2_##name* key;                                                   \
        cb2_given given;                                                   \
        char* claims = NULL;                                               \
        size_t len = 0;                                                    \
        int code;                                                          \
        ZEND_PARSE_PARAMETERS_START(3, parameters)                         \
            Z_PARAM_OBJECT_OF_CLASS(object, cb2_ce_##name)                 \
            Z_PARAM_STR(token)                                             \
            Z_PARAM_OBJECT_OF_CLASS(rules, cb2_ce_rules)                   \
            Z_PARAM_OPTIONAL                                               \
            Z_PARAM_STR(bound)                                             \
            optional                                                       \
        ZEND_PARSE_PARAMETERS_END();                                       \
        if ((key = cb2_handle(object)) == NULL) RETURN_THROWS();           \
        if (!cb2_given_from(&given, rules)) RETURN_THROWS();               \
        (void)table;                                                       \
        code = call;                                                       \
        cb2_given_done(&given);                                            \
        cb2_return_claims(return_value, code, claims, len);                \
    }

#define WITH_TABLE Z_PARAM_OBJECT_OF_CLASS_OR_NULL(table, cb2_ce_claim_table)
#define RULES_OF(given) \
    ZSTR_VAL((given).json), ZSTR_LEN((given).json), BOUND_OF(bound), (given).replay, (given).proof_replay, &(given)

MAKE(Cb2_Token, seal, local_key, 3, , cb2_token_seal(key, TEXT_OF(json), BOUND_OF(bound), &token, NULL))
MAKE(Cb2_Token, sign, secret_key, 3, , cb2_token_sign(key, TEXT_OF(json), BOUND_OF(bound), &token, NULL))
MAKE(Cb2_Compact, seal, local_key, 4, WITH_TABLE,
     cb2_compact_seal_with_table(key, table_of(table), TEXT_OF(json), BOUND_OF(bound), &token, NULL))
MAKE(Cb2_Compact, sign, secret_key, 4, WITH_TABLE,
     cb2_compact_sign_with_table(key, table_of(table), TEXT_OF(json), BOUND_OF(bound), &token, NULL))

OPEN(Cb2_Token, open, local_key, 4, , cb2_token_open(key, TEXT_OF(token), RULES_OF(given), &claims, &len))
OPEN(Cb2_Token, verify, public_key, 4, , cb2_token_verify(key, TEXT_OF(token), RULES_OF(given), &claims, &len))
OPEN(Cb2_Compact, open, local_key, 5, WITH_TABLE,
     cb2_compact_open_with_table(key, table_of(table), TEXT_OF(token), RULES_OF(given), &claims, &len))
OPEN(Cb2_Compact, verify, public_key, 5, WITH_TABLE,
     cb2_compact_verify_with_table(key, table_of(table), TEXT_OF(token), RULES_OF(given), &claims, &len))

ZEND_METHOD(Cb2_Token, peekKeyId) {
    zend_string* token;
    char* id = NULL;
    int code;
    ZEND_PARSE_PARAMETERS_START(1, 1)
        Z_PARAM_STR(token)
    ZEND_PARSE_PARAMETERS_END();
    code = cb2_peek_key_id(TEXT_OF(token), &id);
    cb2_return_optional_text(return_value, code, id);
}

ZEND_METHOD(Cb2_Compact, peekKeyDigest) {
    zend_string* token;
    uint8_t* digest = NULL;
    int code;
    ZEND_PARSE_PARAMETERS_START(1, 1)
        Z_PARAM_STR(token)
    ZEND_PARSE_PARAMETERS_END();
    code = cb2_compact_peek_key_digest(TEXT_OF(token), &digest);
    if (code == CB2_OK && digest == NULL) RETURN_NULL();
    cb2_return_bytes(return_value, code, digest, CB2_KEY_DIGEST_BYTES);
}

ZEND_METHOD(Cb2_Compact, keyDigest) {
    zend_string* id;
    uint8_t* digest = NULL;
    int code;
    ZEND_PARSE_PARAMETERS_START(1, 1)
        Z_PARAM_STR(id)
    ZEND_PARSE_PARAMETERS_END();
    code = cb2_compact_key_digest(TEXT_OF(id), &digest);
    cb2_return_bytes(return_value, code, digest, CB2_KEY_DIGEST_BYTES);
}

/* Makes a raw token. */
#define RAW_MAKE(method, name, function)                                   \
    ZEND_METHOD(Cb2_RawToken, method) {                                    \
        zval* object;                                                      \
        zend_string* message;                                              \
        zend_string* footer = NULL;                                        \
        zend_string* bound = NULL;                                         \
        cb2_##name* key;                                                   \
        char* token = NULL;                                                \
        size_t len = 0;                                                    \
        int code;                                                          \
        ZEND_PARSE_PARAMETERS_START(2, 4)                                  \
            Z_PARAM_OBJECT_OF_CLASS(object, cb2_ce_##name)                 \
            Z_PARAM_STR(message)                                           \
            Z_PARAM_OPTIONAL                                               \
            Z_PARAM_STR(footer)                                            \
            Z_PARAM_STR(bound)                                             \
        ZEND_PARSE_PARAMETERS_END();                                       \
        if ((key = cb2_handle(object)) == NULL) RETURN_THROWS();           \
        code = function(key, BYTES_OF(message), BOUND_OF(footer), BOUND_OF(bound), &token, &len); \
        cb2_return_text(return_value, code, token);                        \
    }

/* Opens a raw token. */
#define RAW_OPEN(method, name, function)                                   \
    ZEND_METHOD(Cb2_RawToken, method) {                                    \
        zval* object;                                                      \
        zend_string* token;                                                \
        zend_string* footer = NULL;                                        \
        zend_string* bound = NULL;                                         \
        zend_long limit = 0;                                               \
        cb2_##name* key;                                                   \
        uint8_t* message = NULL;                                           \
        size_t len = 0;                                                    \
        int code;                                                          \
        ZEND_PARSE_PARAMETERS_START(2, 5)                                  \
            Z_PARAM_OBJECT_OF_CLASS(object, cb2_ce_##name)                 \
            Z_PARAM_STR(token)                                             \
            Z_PARAM_OPTIONAL                                               \
            Z_PARAM_STR(footer)                                            \
            Z_PARAM_STR(bound)                                             \
            Z_PARAM_LONG(limit)                                            \
        ZEND_PARSE_PARAMETERS_END();                                       \
        if (limit < 0) {                                                   \
            zend_argument_value_error(5, "must be 0 or more");             \
            RETURN_THROWS();                                               \
        }                                                                  \
        if ((key = cb2_handle(object)) == NULL) RETURN_THROWS();           \
        code = function(key, TEXT_OF(token), BOUND_OF(footer), BOUND_OF(bound), (size_t)limit, &message, &len); \
        cb2_return_bytes(return_value, code, message, len);                \
    }

RAW_MAKE(seal, local_key, cb2_local_seal)
RAW_MAKE(sign, secret_key, cb2_public_sign)
RAW_OPEN(open, local_key, cb2_local_open)
RAW_OPEN(verify, public_key, cb2_public_verify)

ZEND_METHOD(Cb2_Holder, prove) {
    zval* object;
    zval* request;
    zval *method, *target, *nonce;
    zend_string *token, *id;
    zend_long now = 0, lifetime = 60;
    bool no_now = true;
    void* key;
    const char* nonce_text = NULL;
    size_t nonce_len = 0;
    char* proof = NULL;
    int code;
    ZEND_PARSE_PARAMETERS_START(4, 6)
        Z_PARAM_OBJECT(object)
        Z_PARAM_OBJECT_OF_CLASS(request, cb2_ce_request)
        Z_PARAM_STR(token)
        Z_PARAM_STR(id)
        Z_PARAM_OPTIONAL
        Z_PARAM_LONG_OR_NULL(now, no_now)
        Z_PARAM_LONG(lifetime)
    ZEND_PARSE_PARAMETERS_END();
    if (Z_OBJCE_P(object) != cb2_ce_local_key && Z_OBJCE_P(object) != cb2_ce_secret_key) {
        zend_argument_type_error(1, "must be of type Cb2\\LocalKey|Cb2\\SecretKey, %s given",
                                 ZSTR_VAL(Z_OBJCE_P(object)->name));
        RETURN_THROWS();
    }
    if ((key = cb2_handle(object)) == NULL) RETURN_THROWS();
    method = cb2_property(Z_OBJ_P(request), "method");
    target = cb2_property(Z_OBJ_P(request), "target");
    nonce = cb2_property(Z_OBJ_P(request), "nonce");
    if (Z_TYPE_P(method) != IS_STRING || Z_TYPE_P(target) != IS_STRING) {
        cb2_refuse(CB2_ARGUMENT);
        RETURN_THROWS();
    }
    if (Z_TYPE_P(nonce) == IS_STRING) {
        nonce_text = Z_STRVAL_P(nonce);
        nonce_len = Z_STRLEN_P(nonce);
    }
    if (no_now) now = (zend_long)time(NULL);
    if (Z_OBJCE_P(object) == cb2_ce_local_key)
        code = cb2_holder_prove_local(key, Z_STRVAL_P(method), Z_STRLEN_P(method), Z_STRVAL_P(target), Z_STRLEN_P(target),
                                      nonce_text, nonce_len, TEXT_OF(token), TEXT_OF(id), now, lifetime, &proof, NULL);
    else
        code = cb2_holder_prove(key, Z_STRVAL_P(method), Z_STRLEN_P(method), Z_STRVAL_P(target), Z_STRLEN_P(target),
                                nonce_text, nonce_len, TEXT_OF(token), TEXT_OF(id), now, lifetime, &proof, NULL);
    cb2_return_text(return_value, code, proof);
}

ZEND_METHOD(Cb2_Holder, normalizeTarget) {
    zend_string* uri;
    char* out = NULL;
    int code;
    ZEND_PARSE_PARAMETERS_START(1, 1)
        Z_PARAM_STR(uri)
    ZEND_PARSE_PARAMETERS_END();
    code = cb2_holder_normalize_target(TEXT_OF(uri), &out);
    cb2_return_text(return_value, code, out);
}

/* Encrypts a key with or to another one. */
#define CARRY(Class, method, other, function)                              \
    ZEND_METHOD(Class, method) {                                           \
        zval* with;                                                        \
        zval* object;                                                      \
        cb2_##other* by;                                                   \
        cb2_local_key* key;                                                \
        char* text = NULL;                                                 \
        int code;                                                          \
        ZEND_PARSE_PARAMETERS_START(2, 2)                                  \
            Z_PARAM_OBJECT_OF_CLASS(with, cb2_ce_##other)                  \
            Z_PARAM_OBJECT_OF_CLASS(object, cb2_ce_local_key)              \
        ZEND_PARSE_PARAMETERS_END();                                       \
        if ((by = cb2_handle(with)) == NULL) RETURN_THROWS();              \
        if ((key = cb2_handle(object)) == NULL) RETURN_THROWS();           \
        code = function(by, key, &text);                                   \
        cb2_return_text(return_value, code, text);                         \
    }

/* Opens a key that was encrypted so. */
#define RECEIVE(Class, method, other, function)                            \
    ZEND_METHOD(Class, method) {                                           \
        zend_string* text;                                                 \
        zval* with;                                                        \
        cb2_##other* by;                                                   \
        cb2_local_key* key = NULL;                                         \
        int code;                                                          \
        ZEND_PARSE_PARAMETERS_START(2, 2)                                  \
            Z_PARAM_STR(text)                                              \
            Z_PARAM_OBJECT_OF_CLASS(with, cb2_ce_##other)                  \
        ZEND_PARSE_PARAMETERS_END();                                       \
        if ((by = cb2_handle(with)) == NULL) RETURN_THROWS();              \
        code = function(TEXT_OF(text), by, &key);                          \
        cb2_return_handle(return_value, cb2_ce_local_key, code, key);      \
    }

CARRY(Cb2_KeyWrap, wrap, local_key, cb2_wrap)
CARRY(Cb2_KeySeal, seal, recipient_public_key, cb2_seal)
RECEIVE(Cb2_KeyWrap, unwrap, local_key, cb2_unwrap)
RECEIVE(Cb2_KeySeal, unseal, recipient_key, cb2_unseal)
