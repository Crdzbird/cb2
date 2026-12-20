/* What the files of the extension share. */
#ifndef CB2_PHP_H
#define CB2_PHP_H

#include "php.h"

#define CB2_C_STATIC
#include "cb2_c.h"

extern zend_class_entry* cb2_ce_exception;
extern zend_class_entry* cb2_ce_local_key;
extern zend_class_entry* cb2_ce_secret_key;
extern zend_class_entry* cb2_ce_public_key;
extern zend_class_entry* cb2_ce_recipient_key;
extern zend_class_entry* cb2_ce_recipient_public_key;
extern zend_class_entry* cb2_ce_claim_table;
extern zend_class_entry* cb2_ce_rules;
extern zend_class_entry* cb2_ce_request;

/* A handle of the engine as a PHP object. The PHP object comes last, since
 * PHP allocates its properties after it. */
typedef struct {
    void* handle;
    zend_object std;
} cb2_object;

/* The object around a zend_object. */
cb2_object* cb2_object_of(zend_object* object);

/* The handle of a parameter PHP has checked the class of, or NULL with an
 * exception for an object that was never made properly. */
void* cb2_handle(zval* object);

/* Makes the handlers of the classes that hold a handle. */
void cb2_keys_startup(void);

/* Throws the exception for a code of the engine. An exception that is
 * already there, from a replay check, stays. */
void cb2_refuse(int code);

/* Gives a result of the engine to PHP and releases it, or throws. */
void cb2_return_text(zval* return_value, int code, char* text);
void cb2_return_secret(zval* return_value, char* text);
void cb2_return_optional_text(zval* return_value, int code, char* text);
void cb2_return_bytes(zval* return_value, int code, uint8_t* bytes, size_t len);
void cb2_return_claims(zval* return_value, int code, char* json, size_t len);

/* A new PHP object of a class around a handle, or throws. */
void cb2_return_handle(zval* return_value, zend_class_entry* ce, int code, void* handle);

/* A value as JSON, or NULL with an exception. PHP writes NAN as 0 and only
 * notes the error, so that is looked at too. Release with
 * cb2_release_secret. */
zend_string* cb2_json(zval* value);

/* The claims as a JSON object, the same way. */
zend_string* cb2_claims_json(HashTable* claims);

/* Wipes a text and releases it. */
void cb2_release_secret(zend_string* text);

/* What a call of the engine gets from Rules. */
typedef struct {
    zend_string* json;
    cb2_replay_fn replay;
    cb2_replay_fn proof_replay;
    zend_object* rules;
    bool stopped;
} cb2_given;

/* Reads Rules; false with an exception. */
bool cb2_given_from(cb2_given* given, zval* rules);

/* Releases what the engine got. PHP stops here when a fatal error ended a
 * check inside the engine, which must return first. */
void cb2_given_done(cb2_given* given);

/* A property of Rules or Request, borrowed. */
zval* cb2_property(zend_object* object, const char* name);

#endif
