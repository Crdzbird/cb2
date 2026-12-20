/* Rules and Request, and how the engine gets them. */
#include "cb2_php.h"

#include "zend_closures.h"
#include "zend_exceptions.h"

/* The properties of Rules in the order of its constructor, with the names the
 * engine knows them by. The checks go beside the JSON, as functions. */
static const struct {
    const char* property;
    const char* rule;
} RULES[] = {
    {"issuer", "issuer"},
    {"audience", "audience"},
    {"subject", "subject"},
    {"allowAnyIssuer", "allow_any_issuer"},
    {"allowAnyAudience", "allow_any_audience"},
    {"requireExp", "require_exp"},
    {"now", "now"},
    {"clockSkew", "clock_skew"},
    {"maxLifetime", "max_lifetime"},
    {"maxTokenBytes", "max_token_bytes"},
    {"replay", NULL},
    {"seenJti", "seen_jti"},
    {"requireCnf", "require_cnf"},
    {"ignoreCnf", "ignore_cnf"},
    {"proof", "proof"},
    {"request", NULL},
    {"proofLifetime", "proof_lifetime"},
    {"proofReplay", NULL},
    {"proofSeenJti", "proof_seen_jti"},
};

static const struct {
    const char* property;
    const char* rule;
} REQUEST[] = {{"method", "htm"}, {"target", "htu"}, {"nonce", "nonce"}};

#define COUNT(list) (sizeof(list) / sizeof((list)[0]))

zval* cb2_property(zend_object* object, const char* name) {
    static zval none;
    zval* value = zend_read_property(object->ce, object, name, strlen(name), true, &none);
    ZVAL_DEREF(value);
    return value;
}

/* Writes a property the constructor is giving its one value. */
static bool set(zend_object* object, const char* name, zval* value) {
    zend_update_property(object->ce, object, name, strlen(name), value);
    return EG(exception) == NULL;
}

ZEND_METHOD(Cb2_Request, __construct) {
    zend_object* self = Z_OBJ_P(ZEND_THIS);
    zval* values[3] = {NULL};
    zval none;
    zend_string* method;
    zend_string* target;
    zend_string* nonce = NULL;
    zval given[3];
    size_t i;
    ZEND_PARSE_PARAMETERS_START(2, 3)
        Z_PARAM_STR(method)
        Z_PARAM_STR(target)
        Z_PARAM_OPTIONAL
        Z_PARAM_STR_OR_NULL(nonce)
    ZEND_PARSE_PARAMETERS_END();
    ZVAL_NULL(&none);
    ZVAL_STR(&given[0], method);
    ZVAL_STR(&given[1], target);
    if (nonce != NULL) ZVAL_STR(&given[2], nonce);
    values[0] = &given[0];
    values[1] = &given[1];
    values[2] = nonce == NULL ? &none : &given[2];
    for (i = 0; i < COUNT(REQUEST); i++)
        if (!set(self, REQUEST[i].property, values[i])) RETURN_THROWS();
}

ZEND_METHOD(Cb2_Rules, __construct) {
    zend_object* self = Z_OBJ_P(ZEND_THIS);
    zend_string *issuer = NULL, *audience = NULL, *subject = NULL, *proof = NULL;
    bool any_issuer = false, any_audience = false, require_exp = true, require_cnf = false, ignore_cnf = false;
    zend_long now = 0, skew = 0, max_lifetime = 0, max_bytes = 0, proof_lifetime = 0;
    bool no_now = true, no_lifetime = true, no_bytes = true, no_proof_lifetime = true;
    zval *replay = NULL, *seen = NULL, *request = NULL, *proof_replay = NULL, *proof_seen = NULL;
    zval values[COUNT(RULES)];
    size_t i;
    ZEND_PARSE_PARAMETERS_START(0, 19)
        Z_PARAM_OPTIONAL
        Z_PARAM_STR_OR_NULL(issuer)
        Z_PARAM_STR_OR_NULL(audience)
        Z_PARAM_STR_OR_NULL(subject)
        Z_PARAM_BOOL(any_issuer)
        Z_PARAM_BOOL(any_audience)
        Z_PARAM_BOOL(require_exp)
        Z_PARAM_LONG_OR_NULL(now, no_now)
        Z_PARAM_LONG(skew)
        Z_PARAM_LONG_OR_NULL(max_lifetime, no_lifetime)
        Z_PARAM_LONG_OR_NULL(max_bytes, no_bytes)
        Z_PARAM_OBJECT_OF_CLASS_OR_NULL(replay, zend_ce_closure)
        Z_PARAM_ARRAY_OR_NULL(seen)
        Z_PARAM_BOOL(require_cnf)
        Z_PARAM_BOOL(ignore_cnf)
        Z_PARAM_STR_OR_NULL(proof)
        Z_PARAM_OBJECT_OF_CLASS_OR_NULL(request, cb2_ce_request)
        Z_PARAM_LONG_OR_NULL(proof_lifetime, no_proof_lifetime)
        Z_PARAM_OBJECT_OF_CLASS_OR_NULL(proof_replay, zend_ce_closure)
        Z_PARAM_ARRAY_OR_NULL(proof_seen)
    ZEND_PARSE_PARAMETERS_END();
    for (i = 0; i < COUNT(RULES); i++) ZVAL_NULL(&values[i]);
    if (issuer != NULL) ZVAL_STR(&values[0], issuer);
    if (audience != NULL) ZVAL_STR(&values[1], audience);
    if (subject != NULL) ZVAL_STR(&values[2], subject);
    ZVAL_BOOL(&values[3], any_issuer);
    ZVAL_BOOL(&values[4], any_audience);
    ZVAL_BOOL(&values[5], require_exp);
    if (!no_now) ZVAL_LONG(&values[6], now);
    ZVAL_LONG(&values[7], skew);
    if (!no_lifetime) ZVAL_LONG(&values[8], max_lifetime);
    if (!no_bytes) ZVAL_LONG(&values[9], max_bytes);
    if (replay != NULL) ZVAL_COPY_VALUE(&values[10], replay);
    if (seen != NULL) ZVAL_COPY_VALUE(&values[11], seen);
    ZVAL_BOOL(&values[12], require_cnf);
    ZVAL_BOOL(&values[13], ignore_cnf);
    if (proof != NULL) ZVAL_STR(&values[14], proof);
    if (request != NULL) ZVAL_COPY_VALUE(&values[15], request);
    if (!no_proof_lifetime) ZVAL_LONG(&values[16], proof_lifetime);
    if (proof_replay != NULL) ZVAL_COPY_VALUE(&values[17], proof_replay);
    if (proof_seen != NULL) ZVAL_COPY_VALUE(&values[18], proof_seen);
    for (i = 0; i < COUNT(RULES); i++)
        if (!set(self, RULES[i].property, &values[i])) RETURN_THROWS();
}

/* Asks a closure about an id. An exception or a fatal error inside it
 * refuses the token, and goes on once the engine has returned. */
static int ask(cb2_given* given, const char* property, const char* jti, size_t len) {
    zval result;
    zval id;
    int accepted;
    if (EG(exception) != NULL || given->stopped) return 0;
    ZVAL_UNDEF(&result);
    ZVAL_STRINGL(&id, jti, len);
    zend_try {
        call_user_function(NULL, NULL, cb2_property(given->rules, property), &result, 1, &id);
    } zend_catch {
        given->stopped = true;
    } zend_end_try();
    if (given->stopped) return 0;
    accepted = EG(exception) == NULL && zend_is_true(&result);
    zval_ptr_dtor(&result);
    zval_ptr_dtor(&id);
    return accepted;
}

static int ask_replay(void* given, const char* jti, size_t len) {
    return ask(given, "replay", jti, len);
}

static int ask_proof_replay(void* given, const char* jti, size_t len) {
    return ask(given, "proofReplay", jti, len);
}

/* Adds a property under the name of its rule, when it has a value. */
static void add(zval* to, zend_object* from, const char* property, const char* rule) {
    zval* value = cb2_property(from, property);
    if (rule == NULL || Z_TYPE_P(value) == IS_NULL) return;
    Z_TRY_ADDREF_P(value);
    add_assoc_zval(to, rule, value);
}

bool cb2_given_from(cb2_given* given, zval* rules) {
    zend_object* object = Z_OBJ_P(rules);
    zval* request = cb2_property(object, "request");
    zval all;
    size_t i;
    array_init(&all);
    for (i = 0; i < COUNT(RULES); i++) add(&all, object, RULES[i].property, RULES[i].rule);
    if (Z_TYPE_P(request) == IS_OBJECT) {
        zval inner;
        array_init(&inner);
        for (i = 0; i < COUNT(REQUEST); i++) add(&inner, Z_OBJ_P(request), REQUEST[i].property, REQUEST[i].rule);
        add_assoc_zval(&all, "request", &inner);
    }
    given->rules = object;
    given->stopped = false;
    given->replay = Z_TYPE_P(cb2_property(object, "replay")) == IS_OBJECT ? ask_replay : NULL;
    given->proof_replay = Z_TYPE_P(cb2_property(object, "proofReplay")) == IS_OBJECT ? ask_proof_replay : NULL;
    if (given->replay != NULL) add_assoc_bool(&all, "replay", true);
    given->json = cb2_claims_json(Z_ARRVAL(all));
    zval_ptr_dtor(&all);
    return given->json != NULL;
}

void cb2_given_done(cb2_given* given) {
    cb2_release_secret(given->json);
    if (given->stopped) zend_bailout();
}
