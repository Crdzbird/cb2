/* The PHP extension cb2: the classes of cb2.stub.php over the C library. */
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "src/cb2_php.h"

#include "ext/json/php_json.h"
#include "ext/spl/spl_exceptions.h"
#include "ext/standard/info.h"
#include "zend_attributes.h"

#include "cb2_arginfo.h"

zend_class_entry* cb2_ce_exception;
zend_class_entry* cb2_ce_local_key;
zend_class_entry* cb2_ce_secret_key;
zend_class_entry* cb2_ce_public_key;
zend_class_entry* cb2_ce_recipient_key;
zend_class_entry* cb2_ce_recipient_public_key;
zend_class_entry* cb2_ce_claim_table;
zend_class_entry* cb2_ce_rules;
zend_class_entry* cb2_ce_request;

PHP_MINIT_FUNCTION(cb2) {
    (void)type;
    (void)module_number;
    cb2_ce_exception = register_class_Cb2_Cb2Exception(spl_ce_RuntimeException);
    cb2_ce_local_key = register_class_Cb2_LocalKey();
    cb2_ce_secret_key = register_class_Cb2_SecretKey();
    cb2_ce_public_key = register_class_Cb2_PublicKey();
    cb2_ce_recipient_key = register_class_Cb2_RecipientKey();
    cb2_ce_recipient_public_key = register_class_Cb2_RecipientPublicKey();
    cb2_ce_claim_table = register_class_Cb2_ClaimTable();
    cb2_ce_request = register_class_Cb2_Request();
    cb2_ce_rules = register_class_Cb2_Rules();
    register_class_Cb2_Token();
    register_class_Cb2_Compact();
    register_class_Cb2_RawToken();
    register_class_Cb2_Holder();
    register_class_Cb2_KeyWrap();
    register_class_Cb2_KeySeal();
    cb2_keys_startup();
    return SUCCESS;
}

PHP_MINFO_FUNCTION(cb2) {
    (void)zend_module;
    php_info_print_table_start();
    php_info_print_table_row(2, "cb2 tokens", "enabled");
    php_info_print_table_row(2, "version", cb2_version());
    php_info_print_table_end();
}

static const zend_module_dep cb2_needs[] = {ZEND_MOD_REQUIRED("json") ZEND_MOD_REQUIRED("spl") ZEND_MOD_END};

zend_module_entry cb2_module_entry = {
    STANDARD_MODULE_HEADER_EX,
    NULL,
    cb2_needs,
    "cb2",
    NULL,
    PHP_MINIT(cb2),
    NULL,
    NULL,
    NULL,
    PHP_MINFO(cb2),
    PHP_CB2_VERSION,
    STANDARD_MODULE_PROPERTIES,
};

#ifdef COMPILE_DL_CB2
#ifdef ZTS
ZEND_TSRMLS_CACHE_DEFINE()
#endif
ZEND_GET_MODULE(cb2)
#endif
