/* Results of the engine on their way to PHP, and the exception. */
#include "cb2_php.h"

#include "ext/json/php_json.h"
#include "zend_exceptions.h"
#include "zend_smart_str.h"

#if PHP_VERSION_ID >= 80600
#define CB2_JSON_ERROR JSON_G(error_details).code
#else
#define CB2_JSON_ERROR JSON_G(error_code)
#endif

void cb2_refuse(int code) {
    zval exception;
    zval name;
    zval message;
    if (EG(exception) != NULL) return;
    object_init_ex(&exception, cb2_ce_exception);
    ZVAL_STRING(&name, cb2_error_name(code));
    ZVAL_STR(&message, zend_strpprintf(0, "cb2: %s", Z_STRVAL(name)));
    zend_update_property(zend_ce_exception, Z_OBJ(exception), ZEND_STRL("message"), &message);
    zend_update_property_long(zend_ce_exception, Z_OBJ(exception), ZEND_STRL("code"), code);
    zend_update_property(cb2_ce_exception, Z_OBJ(exception), ZEND_STRL("name"), &name);
    zval_ptr_dtor(&name);
    zval_ptr_dtor(&message);
    zend_throw_exception_object(&exception);
}

void cb2_return_text(zval* return_value, int code, char* text) {
    if (code != CB2_OK || text == NULL) {
        cb2_refuse(code == CB2_OK ? CB2_INTERNAL : code);
        return;
    }
    RETVAL_STRING(text);
    cb2_free(text);
}

void cb2_return_secret(zval* return_value, char* text) {
    if (text == NULL) {
        cb2_refuse(CB2_INTERNAL);
        return;
    }
    RETVAL_STRING(text);
    cb2_free_secret(text);
}

void cb2_return_optional_text(zval* return_value, int code, char* text) {
    if (code == CB2_OK && text == NULL) RETURN_NULL();
    cb2_return_text(return_value, code, text);
}

void cb2_return_bytes(zval* return_value, int code, uint8_t* bytes, size_t len) {
    if (code != CB2_OK || bytes == NULL) {
        cb2_refuse(code == CB2_OK ? CB2_INTERNAL : code);
        return;
    }
    RETVAL_STRINGL((const char*)bytes, len);
    cb2_free_wiped(bytes, len);
}

void cb2_return_claims(zval* return_value, int code, char* json, size_t len) {
    if (code != CB2_OK) {
        cb2_refuse(code);
        return;
    }
    if (php_json_decode_ex(return_value, json, len, PHP_JSON_OBJECT_AS_ARRAY | PHP_JSON_BIGINT_AS_STRING,
                           PHP_JSON_PARSER_DEFAULT_DEPTH) != SUCCESS)
        cb2_refuse(CB2_CLAIMS_MALFORMED);
    cb2_free_wiped(json, len);
}

void cb2_return_handle(zval* return_value, zend_class_entry* ce, int code, void* handle) {
    if (code != CB2_OK) {
        cb2_refuse(code);
        return;
    }
    object_init_ex(return_value, ce);
    cb2_object_of(Z_OBJ_P(return_value))->handle = handle;
}

zend_string* cb2_json(zval* value) {
    smart_str json = {0};
    zend_result result =
        php_json_encode_ex(&json, value,
                           PHP_JSON_UNESCAPED_SLASHES | PHP_JSON_UNESCAPED_UNICODE | PHP_JSON_UNESCAPED_LINE_TERMINATORS |
                               PHP_JSON_PRESERVE_ZERO_FRACTION,
                           PHP_JSON_PARSER_DEFAULT_DEPTH);
    if (result != SUCCESS || CB2_JSON_ERROR != PHP_JSON_ERROR_NONE) {
        smart_str_free(&json);
        cb2_refuse(CB2_ARGUMENT);
        return NULL;
    }
    smart_str_0(&json);
    return json.s;
}

zend_string* cb2_claims_json(HashTable* claims) {
    zval value;
    if (zend_hash_num_elements(claims) == 0) return zend_string_init(ZEND_STRL("{}"), 0);
    ZVAL_ARR(&value, claims);
    return cb2_json(&value);
}

void cb2_release_secret(zend_string* text) {
    if (GC_REFCOUNT(text) == 1 && !ZSTR_IS_INTERNED(text)) ZEND_SECURE_ZERO(ZSTR_VAL(text), ZSTR_LEN(text));
    zend_string_release(text);
}
