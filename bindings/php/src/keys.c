/* The classes that hold a handle of the engine. */
#include "cb2_php.h"

#include "zend_exceptions.h"

static zend_object_handlers local_handlers;
static zend_object_handlers secret_handlers;
static zend_object_handlers public_handlers;
static zend_object_handlers recipient_handlers;
static zend_object_handlers recipient_public_handlers;
static zend_object_handlers table_handlers;

cb2_object* cb2_object_of(zend_object* object) {
    return (cb2_object*)((char*)object - offsetof(cb2_object, std));
}

void* cb2_handle(zval* object) {
    void* handle = cb2_object_of(Z_OBJ_P(object))->handle;
    if (handle == NULL) zend_throw_error(NULL, "This %s was never made", ZSTR_VAL(Z_OBJCE_P(object)->name));
    return handle;
}

static zend_object* create(zend_class_entry* ce, const zend_object_handlers* handlers) {
    cb2_object* object = zend_object_alloc(sizeof(cb2_object), ce);
    zend_object_std_init(&object->std, ce);
    object_properties_init(&object->std, ce);
    object->std.handlers = handlers;
    return &object->std;
}

/* Each class has its own function to make an object and to release it. */
#define HOLDER(name, type, release)                                        \
    static zend_object* create_##name(zend_class_entry* ce) {              \
        return create(ce, &name##_handlers);                               \
    }                                                                      \
    static void free_##name(zend_object* object) {                         \
        release((type*)cb2_object_of(object)->handle);                     \
        zend_object_std_dtor(object);                                      \
    }                                                                      \
    static void startup_##name(zend_class_entry* ce) {                     \
        memcpy(&name##_handlers, &std_object_handlers, sizeof(zend_object_handlers)); \
        name##_handlers.offset = offsetof(cb2_object, std);              \
        name##_handlers.free_obj = free_##name;                            \
        name##_handlers.clone_obj = NULL;                                  \
        name##_handlers.compare = zend_objects_not_comparable;             \
        ce->create_object = create_##name;                                 \
    }

HOLDER(local, cb2_local_key, cb2_local_key_free)
HOLDER(secret, cb2_secret_key, cb2_secret_key_free)
HOLDER(public, cb2_public_key, cb2_public_key_free)
HOLDER(recipient, cb2_recipient_key, cb2_recipient_key_free)
HOLDER(recipient_public, cb2_recipient_public_key, cb2_recipient_public_key_free)
HOLDER(table, cb2_claim_table, cb2_claim_table_free)

void cb2_keys_startup(void) {
    startup_local(cb2_ce_local_key);
    startup_secret(cb2_ce_secret_key);
    startup_public(cb2_ce_public_key);
    startup_recipient(cb2_ce_recipient_key);
    startup_recipient_public(cb2_ce_recipient_public_key);
    startup_table(cb2_ce_claim_table);
}

/* The methods that differ only in the kind of key. */
#define CONSTRUCTOR(Class)                                                 \
    ZEND_METHOD(Cb2_##Class, __construct) {                                \
        ZEND_PARSE_PARAMETERS_NONE();                                      \
    }

#define GENERATE(Class, name)                                              \
    ZEND_METHOD(Cb2_##Class, generate) {                                   \
        cb2_##name* key = NULL;                                            \
        int code;                                                          \
        ZEND_PARSE_PARAMETERS_NONE();                                      \
        code = cb2_##name##_generate(&key);                                \
        cb2_return_handle(return_value, cb2_ce_##name, code, key);         \
    }

#define FROM(Class, method, name, type, function)                          \
    ZEND_METHOD(Cb2_##Class, method) {                                     \
        cb2_##name* key = NULL;                                            \
        zend_string* from;                                                 \
        int code;                                                          \
        ZEND_PARSE_PARAMETERS_START(1, 1)                                  \
            Z_PARAM_STR(from)                                              \
        ZEND_PARSE_PARAMETERS_END();                                       \
        code = function((const type*)ZSTR_VAL(from), ZSTR_LEN(from), &key); \
        cb2_return_handle(return_value, cb2_ce_##name, code, key);         \
    }

#define TEXT(Class, method, name, function, give)                          \
    ZEND_METHOD(Cb2_##Class, method) {                                     \
        cb2_##name* key;                                                   \
        ZEND_PARSE_PARAMETERS_NONE();                                      \
        if ((key = cb2_handle(ZEND_THIS)) == NULL) RETURN_THROWS();        \
        give;                                                              \
    }

#define PUBLIC_TEXT(Class, method, name, function) \
    TEXT(Class, method, name, function, cb2_return_text(return_value, CB2_OK, function(key)))
#define SECRET_TEXT(Class, method, name, function) \
    TEXT(Class, method, name, function, cb2_return_secret(return_value, function(key)))
#define OPTIONAL_TEXT(Class, method, name, function) \
    TEXT(Class, method, name, function, cb2_return_optional_text(return_value, CB2_OK, function(key)))

#define HALF(Class, name, half)                                            \
    ZEND_METHOD(Cb2_##Class, publicKey) {                                  \
        cb2_##name* key;                                                   \
        cb2_##half* other = NULL;                                          \
        int code;                                                          \
        ZEND_PARSE_PARAMETERS_NONE();                                      \
        if ((key = cb2_handle(ZEND_THIS)) == NULL) RETURN_THROWS();        \
        code = cb2_##name##_public_key(key, &other);                       \
        cb2_return_handle(return_value, cb2_ce_##half, code, other);       \
    }

/* The engine copies a key only through its text, so the new object with the
 * other id is read from that. */
#define WITH_KEY_ID(Class, name, release)                                  \
    ZEND_METHOD(Cb2_##Class, withKeyId) {                                  \
        cb2_##name* key;                                                   \
        cb2_##name* copy = NULL;                                           \
        zend_string* id;                                                   \
        char* text;                                                        \
        int code = CB2_INTERNAL;                                           \
        ZEND_PARSE_PARAMETERS_START(1, 1)                                  \
            Z_PARAM_STR_OR_NULL(id)                                        \
        ZEND_PARSE_PARAMETERS_END();                                       \
        if ((key = cb2_handle(ZEND_THIS)) == NULL) RETURN_THROWS();        \
        text = cb2_##name##_to_paserk(key);                                \
        if (text != NULL) {                                                \
            code = cb2_##name##_from_paserk(text, strlen(text), &copy);    \
            release(text);                                                 \
        }                                                                  \
        if (code == CB2_OK && id == NULL) cb2_##name##_clear_key_id(copy); \
        if (code == CB2_OK && id != NULL) code = cb2_##name##_set_key_id(copy, ZSTR_VAL(id), ZSTR_LEN(id)); \
        if (code != CB2_OK) cb2_##name##_free(copy);                       \
        cb2_return_handle(return_value, cb2_ce_##name, code, copy);        \
    }

CONSTRUCTOR(LocalKey)
GENERATE(LocalKey, local_key)
FROM(LocalKey, fromBytes, local_key, uint8_t, cb2_local_key_from_bytes)
FROM(LocalKey, fromPaserk, local_key, char, cb2_local_key_from_paserk)
SECRET_TEXT(LocalKey, toPaserk, local_key, cb2_local_key_to_paserk)
PUBLIC_TEXT(LocalKey, paserkId, local_key, cb2_local_key_paserk_id)
OPTIONAL_TEXT(LocalKey, keyId, local_key, cb2_local_key_key_id)
WITH_KEY_ID(LocalKey, local_key, cb2_free_secret)

CONSTRUCTOR(SecretKey)
GENERATE(SecretKey, secret_key)
FROM(SecretKey, fromBytes, secret_key, uint8_t, cb2_secret_key_from_bytes)
FROM(SecretKey, fromPaserk, secret_key, char, cb2_secret_key_from_paserk)
SECRET_TEXT(SecretKey, toPaserk, secret_key, cb2_secret_key_to_paserk)
HALF(SecretKey, secret_key, public_key)
OPTIONAL_TEXT(SecretKey, keyId, secret_key, cb2_secret_key_key_id)
WITH_KEY_ID(SecretKey, secret_key, cb2_free_secret)

CONSTRUCTOR(PublicKey)
FROM(PublicKey, fromBytes, public_key, uint8_t, cb2_public_key_from_bytes)
FROM(PublicKey, fromPaserk, public_key, char, cb2_public_key_from_paserk)
PUBLIC_TEXT(PublicKey, toPaserk, public_key, cb2_public_key_to_paserk)
PUBLIC_TEXT(PublicKey, paserkId, public_key, cb2_public_key_paserk_id)
OPTIONAL_TEXT(PublicKey, keyId, public_key, cb2_public_key_key_id)
WITH_KEY_ID(PublicKey, public_key, cb2_free)

CONSTRUCTOR(RecipientKey)
GENERATE(RecipientKey, recipient_key)
FROM(RecipientKey, fromBytes, recipient_key, uint8_t, cb2_recipient_key_from_bytes)
FROM(RecipientKey, fromPaserk, recipient_key, char, cb2_recipient_key_from_paserk)
SECRET_TEXT(RecipientKey, toPaserk, recipient_key, cb2_recipient_key_to_paserk)
HALF(RecipientKey, recipient_key, recipient_public_key)
PUBLIC_TEXT(RecipientKey, paserkId, recipient_key, cb2_recipient_key_paserk_id)

CONSTRUCTOR(RecipientPublicKey)
FROM(RecipientPublicKey, fromBytes, recipient_public_key, uint8_t, cb2_recipient_public_key_from_bytes)
FROM(RecipientPublicKey, fromPaserk, recipient_public_key, char, cb2_recipient_public_key_from_paserk)
PUBLIC_TEXT(RecipientPublicKey, toPaserk, recipient_public_key, cb2_recipient_public_key_to_paserk)
PUBLIC_TEXT(RecipientPublicKey, paserkId, recipient_public_key, cb2_recipient_public_key_paserk_id)

ZEND_METHOD(Cb2_ClaimTable, __construct) {
    cb2_object* object = cb2_object_of(Z_OBJ_P(ZEND_THIS));
    cb2_claim_table* table = NULL;
    zend_string* json;
    zval* entries;
    int code;
    ZEND_PARSE_PARAMETERS_START(1, 1)
        Z_PARAM_ARRAY(entries)
    ZEND_PARSE_PARAMETERS_END();
    if (object->handle != NULL) {
        zend_throw_error(NULL, "This Cb2\\ClaimTable is made already");
        RETURN_THROWS();
    }
    if ((json = cb2_json(entries)) == NULL) RETURN_THROWS();
    code = cb2_claim_table_from_json(ZSTR_VAL(json), ZSTR_LEN(json), &table);
    cb2_release_secret(json);
    if (code != CB2_OK) {
        cb2_refuse(code);
        RETURN_THROWS();
    }
    object->handle = table;
}

ZEND_METHOD(Cb2_ClaimTable, digest) {
    cb2_claim_table* table;
    uint8_t* digest = NULL;
    int code;
    ZEND_PARSE_PARAMETERS_NONE();
    if ((table = cb2_handle(ZEND_THIS)) == NULL) RETURN_THROWS();
    code = cb2_claim_table_digest(table, &digest);
    cb2_return_bytes(return_value, code, digest, CB2_CLAIM_TABLE_DIGEST_BYTES);
}
