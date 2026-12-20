/* This is a generated file, edit the .stub.php file instead.
 * Stub hash: f632161573b92ef21410b7fed783db6ed8964f2c */

ZEND_BEGIN_ARG_INFO_EX(arginfo_class_Cb2_LocalKey___construct, 0, 0, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_OBJ_INFO_EX(arginfo_class_Cb2_LocalKey_generate, 0, 0, Cb2\\LocalKey, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_OBJ_INFO_EX(arginfo_class_Cb2_LocalKey_fromBytes, 0, 1, Cb2\\LocalKey, 0)
	ZEND_ARG_TYPE_INFO(0, bytes, IS_STRING, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_OBJ_INFO_EX(arginfo_class_Cb2_LocalKey_fromPaserk, 0, 1, Cb2\\LocalKey, 0)
	ZEND_ARG_TYPE_INFO(0, text, IS_STRING, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_class_Cb2_LocalKey_toPaserk, 0, 0, IS_STRING, 0)
ZEND_END_ARG_INFO()

#define arginfo_class_Cb2_LocalKey_paserkId arginfo_class_Cb2_LocalKey_toPaserk

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_class_Cb2_LocalKey_keyId, 0, 0, IS_STRING, 1)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_OBJ_INFO_EX(arginfo_class_Cb2_LocalKey_withKeyId, 0, 1, Cb2\\LocalKey, 0)
	ZEND_ARG_TYPE_INFO(0, id, IS_STRING, 1)
ZEND_END_ARG_INFO()

#define arginfo_class_Cb2_SecretKey___construct arginfo_class_Cb2_LocalKey___construct

ZEND_BEGIN_ARG_WITH_RETURN_OBJ_INFO_EX(arginfo_class_Cb2_SecretKey_generate, 0, 0, Cb2\\SecretKey, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_OBJ_INFO_EX(arginfo_class_Cb2_SecretKey_fromBytes, 0, 1, Cb2\\SecretKey, 0)
	ZEND_ARG_TYPE_INFO(0, bytes, IS_STRING, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_OBJ_INFO_EX(arginfo_class_Cb2_SecretKey_fromPaserk, 0, 1, Cb2\\SecretKey, 0)
	ZEND_ARG_TYPE_INFO(0, text, IS_STRING, 0)
ZEND_END_ARG_INFO()

#define arginfo_class_Cb2_SecretKey_toPaserk arginfo_class_Cb2_LocalKey_toPaserk

ZEND_BEGIN_ARG_WITH_RETURN_OBJ_INFO_EX(arginfo_class_Cb2_SecretKey_publicKey, 0, 0, Cb2\\PublicKey, 0)
ZEND_END_ARG_INFO()

#define arginfo_class_Cb2_SecretKey_keyId arginfo_class_Cb2_LocalKey_keyId

ZEND_BEGIN_ARG_WITH_RETURN_OBJ_INFO_EX(arginfo_class_Cb2_SecretKey_withKeyId, 0, 1, Cb2\\SecretKey, 0)
	ZEND_ARG_TYPE_INFO(0, id, IS_STRING, 1)
ZEND_END_ARG_INFO()

#define arginfo_class_Cb2_PublicKey___construct arginfo_class_Cb2_LocalKey___construct

ZEND_BEGIN_ARG_WITH_RETURN_OBJ_INFO_EX(arginfo_class_Cb2_PublicKey_fromBytes, 0, 1, Cb2\\PublicKey, 0)
	ZEND_ARG_TYPE_INFO(0, bytes, IS_STRING, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_OBJ_INFO_EX(arginfo_class_Cb2_PublicKey_fromPaserk, 0, 1, Cb2\\PublicKey, 0)
	ZEND_ARG_TYPE_INFO(0, text, IS_STRING, 0)
ZEND_END_ARG_INFO()

#define arginfo_class_Cb2_PublicKey_toPaserk arginfo_class_Cb2_LocalKey_toPaserk

#define arginfo_class_Cb2_PublicKey_paserkId arginfo_class_Cb2_LocalKey_toPaserk

#define arginfo_class_Cb2_PublicKey_keyId arginfo_class_Cb2_LocalKey_keyId

ZEND_BEGIN_ARG_WITH_RETURN_OBJ_INFO_EX(arginfo_class_Cb2_PublicKey_withKeyId, 0, 1, Cb2\\PublicKey, 0)
	ZEND_ARG_TYPE_INFO(0, id, IS_STRING, 1)
ZEND_END_ARG_INFO()

#define arginfo_class_Cb2_RecipientKey___construct arginfo_class_Cb2_LocalKey___construct

ZEND_BEGIN_ARG_WITH_RETURN_OBJ_INFO_EX(arginfo_class_Cb2_RecipientKey_generate, 0, 0, Cb2\\RecipientKey, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_OBJ_INFO_EX(arginfo_class_Cb2_RecipientKey_fromBytes, 0, 1, Cb2\\RecipientKey, 0)
	ZEND_ARG_TYPE_INFO(0, bytes, IS_STRING, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_OBJ_INFO_EX(arginfo_class_Cb2_RecipientKey_fromPaserk, 0, 1, Cb2\\RecipientKey, 0)
	ZEND_ARG_TYPE_INFO(0, text, IS_STRING, 0)
ZEND_END_ARG_INFO()

#define arginfo_class_Cb2_RecipientKey_toPaserk arginfo_class_Cb2_LocalKey_toPaserk

ZEND_BEGIN_ARG_WITH_RETURN_OBJ_INFO_EX(arginfo_class_Cb2_RecipientKey_publicKey, 0, 0, Cb2\\RecipientPublicKey, 0)
ZEND_END_ARG_INFO()

#define arginfo_class_Cb2_RecipientKey_paserkId arginfo_class_Cb2_LocalKey_toPaserk

#define arginfo_class_Cb2_RecipientPublicKey___construct arginfo_class_Cb2_LocalKey___construct

ZEND_BEGIN_ARG_WITH_RETURN_OBJ_INFO_EX(arginfo_class_Cb2_RecipientPublicKey_fromBytes, 0, 1, Cb2\\RecipientPublicKey, 0)
	ZEND_ARG_TYPE_INFO(0, bytes, IS_STRING, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_OBJ_INFO_EX(arginfo_class_Cb2_RecipientPublicKey_fromPaserk, 0, 1, Cb2\\RecipientPublicKey, 0)
	ZEND_ARG_TYPE_INFO(0, text, IS_STRING, 0)
ZEND_END_ARG_INFO()

#define arginfo_class_Cb2_RecipientPublicKey_toPaserk arginfo_class_Cb2_LocalKey_toPaserk

#define arginfo_class_Cb2_RecipientPublicKey_paserkId arginfo_class_Cb2_LocalKey_toPaserk

ZEND_BEGIN_ARG_INFO_EX(arginfo_class_Cb2_ClaimTable___construct, 0, 0, 1)
	ZEND_ARG_TYPE_INFO(0, entries, IS_ARRAY, 0)
ZEND_END_ARG_INFO()

#define arginfo_class_Cb2_ClaimTable_digest arginfo_class_Cb2_LocalKey_toPaserk

ZEND_BEGIN_ARG_INFO_EX(arginfo_class_Cb2_Rules___construct, 0, 0, 0)
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, issuer, IS_STRING, 1, "null")
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, audience, IS_STRING, 1, "null")
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, subject, IS_STRING, 1, "null")
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, allowAnyIssuer, _IS_BOOL, 0, "false")
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, allowAnyAudience, _IS_BOOL, 0, "false")
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, requireExp, _IS_BOOL, 0, "true")
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, now, IS_LONG, 1, "null")
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, clockSkew, IS_LONG, 0, "0")
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, maxLifetime, IS_LONG, 1, "null")
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, maxTokenBytes, IS_LONG, 1, "null")
	ZEND_ARG_OBJ_INFO_WITH_DEFAULT_VALUE(0, replay, Closure, 1, "null")
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, seenJti, IS_ARRAY, 1, "null")
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, requireCnf, _IS_BOOL, 0, "false")
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, ignoreCnf, _IS_BOOL, 0, "false")
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, proof, IS_STRING, 1, "null")
	ZEND_ARG_OBJ_INFO_WITH_DEFAULT_VALUE(0, request, Cb2\\Request, 1, "null")
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, proofLifetime, IS_LONG, 1, "null")
	ZEND_ARG_OBJ_INFO_WITH_DEFAULT_VALUE(0, proofReplay, Closure, 1, "null")
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, proofSeenJti, IS_ARRAY, 1, "null")
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_INFO_EX(arginfo_class_Cb2_Request___construct, 0, 0, 2)
	ZEND_ARG_TYPE_INFO(0, method, IS_STRING, 0)
	ZEND_ARG_TYPE_INFO(0, target, IS_STRING, 0)
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, nonce, IS_STRING, 1, "null")
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_class_Cb2_Token_seal, 0, 2, IS_STRING, 0)
	ZEND_ARG_OBJ_INFO(0, key, Cb2\\LocalKey, 0)
	ZEND_ARG_TYPE_INFO(0, claims, IS_ARRAY, 0)
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, implicit, IS_STRING, 0, "\"\"")
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_class_Cb2_Token_sign, 0, 2, IS_STRING, 0)
	ZEND_ARG_OBJ_INFO(0, key, Cb2\\SecretKey, 0)
	ZEND_ARG_TYPE_INFO(0, claims, IS_ARRAY, 0)
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, implicit, IS_STRING, 0, "\"\"")
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_class_Cb2_Token_open, 0, 3, IS_ARRAY, 0)
	ZEND_ARG_OBJ_INFO(0, key, Cb2\\LocalKey, 0)
	ZEND_ARG_TYPE_INFO(0, token, IS_STRING, 0)
	ZEND_ARG_OBJ_INFO(0, rules, Cb2\\Rules, 0)
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, implicit, IS_STRING, 0, "\"\"")
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_class_Cb2_Token_verify, 0, 3, IS_ARRAY, 0)
	ZEND_ARG_OBJ_INFO(0, key, Cb2\\PublicKey, 0)
	ZEND_ARG_TYPE_INFO(0, token, IS_STRING, 0)
	ZEND_ARG_OBJ_INFO(0, rules, Cb2\\Rules, 0)
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, implicit, IS_STRING, 0, "\"\"")
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_class_Cb2_Token_peekKeyId, 0, 1, IS_STRING, 1)
	ZEND_ARG_TYPE_INFO(0, token, IS_STRING, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_class_Cb2_Compact_seal, 0, 2, IS_STRING, 0)
	ZEND_ARG_OBJ_INFO(0, key, Cb2\\LocalKey, 0)
	ZEND_ARG_TYPE_INFO(0, claims, IS_ARRAY, 0)
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, implicit, IS_STRING, 0, "\"\"")
	ZEND_ARG_OBJ_INFO_WITH_DEFAULT_VALUE(0, table, Cb2\\ClaimTable, 1, "null")
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_class_Cb2_Compact_sign, 0, 2, IS_STRING, 0)
	ZEND_ARG_OBJ_INFO(0, key, Cb2\\SecretKey, 0)
	ZEND_ARG_TYPE_INFO(0, claims, IS_ARRAY, 0)
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, implicit, IS_STRING, 0, "\"\"")
	ZEND_ARG_OBJ_INFO_WITH_DEFAULT_VALUE(0, table, Cb2\\ClaimTable, 1, "null")
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_class_Cb2_Compact_open, 0, 3, IS_ARRAY, 0)
	ZEND_ARG_OBJ_INFO(0, key, Cb2\\LocalKey, 0)
	ZEND_ARG_TYPE_INFO(0, token, IS_STRING, 0)
	ZEND_ARG_OBJ_INFO(0, rules, Cb2\\Rules, 0)
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, implicit, IS_STRING, 0, "\"\"")
	ZEND_ARG_OBJ_INFO_WITH_DEFAULT_VALUE(0, table, Cb2\\ClaimTable, 1, "null")
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_class_Cb2_Compact_verify, 0, 3, IS_ARRAY, 0)
	ZEND_ARG_OBJ_INFO(0, key, Cb2\\PublicKey, 0)
	ZEND_ARG_TYPE_INFO(0, token, IS_STRING, 0)
	ZEND_ARG_OBJ_INFO(0, rules, Cb2\\Rules, 0)
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, implicit, IS_STRING, 0, "\"\"")
	ZEND_ARG_OBJ_INFO_WITH_DEFAULT_VALUE(0, table, Cb2\\ClaimTable, 1, "null")
ZEND_END_ARG_INFO()

#define arginfo_class_Cb2_Compact_peekKeyDigest arginfo_class_Cb2_Token_peekKeyId

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_class_Cb2_Compact_keyDigest, 0, 1, IS_STRING, 0)
	ZEND_ARG_TYPE_INFO(0, id, IS_STRING, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_class_Cb2_RawToken_seal, 0, 2, IS_STRING, 0)
	ZEND_ARG_OBJ_INFO(0, key, Cb2\\LocalKey, 0)
	ZEND_ARG_TYPE_INFO(0, message, IS_STRING, 0)
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, footer, IS_STRING, 0, "\"\"")
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, implicit, IS_STRING, 0, "\"\"")
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_class_Cb2_RawToken_sign, 0, 2, IS_STRING, 0)
	ZEND_ARG_OBJ_INFO(0, key, Cb2\\SecretKey, 0)
	ZEND_ARG_TYPE_INFO(0, message, IS_STRING, 0)
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, footer, IS_STRING, 0, "\"\"")
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, implicit, IS_STRING, 0, "\"\"")
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_class_Cb2_RawToken_open, 0, 2, IS_STRING, 0)
	ZEND_ARG_OBJ_INFO(0, key, Cb2\\LocalKey, 0)
	ZEND_ARG_TYPE_INFO(0, token, IS_STRING, 0)
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, footer, IS_STRING, 0, "\"\"")
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, implicit, IS_STRING, 0, "\"\"")
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, maxTokenBytes, IS_LONG, 0, "0")
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_class_Cb2_RawToken_verify, 0, 2, IS_STRING, 0)
	ZEND_ARG_OBJ_INFO(0, key, Cb2\\PublicKey, 0)
	ZEND_ARG_TYPE_INFO(0, token, IS_STRING, 0)
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, footer, IS_STRING, 0, "\"\"")
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, implicit, IS_STRING, 0, "\"\"")
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, maxTokenBytes, IS_LONG, 0, "0")
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_class_Cb2_Holder_prove, 0, 4, IS_STRING, 0)
	ZEND_ARG_OBJ_TYPE_MASK(0, key, Cb2\\LocalKey|Cb2\\SecretKey, 0, NULL)
	ZEND_ARG_OBJ_INFO(0, request, Cb2\\Request, 0)
	ZEND_ARG_TYPE_INFO(0, accessToken, IS_STRING, 0)
	ZEND_ARG_TYPE_INFO(0, id, IS_STRING, 0)
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, now, IS_LONG, 1, "null")
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, lifetime, IS_LONG, 0, "60")
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_class_Cb2_Holder_normalizeTarget, 0, 1, IS_STRING, 0)
	ZEND_ARG_TYPE_INFO(0, uri, IS_STRING, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_class_Cb2_KeyWrap_wrap, 0, 2, IS_STRING, 0)
	ZEND_ARG_OBJ_INFO(0, wrapping, Cb2\\LocalKey, 0)
	ZEND_ARG_OBJ_INFO(0, key, Cb2\\LocalKey, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_OBJ_INFO_EX(arginfo_class_Cb2_KeyWrap_unwrap, 0, 2, Cb2\\LocalKey, 0)
	ZEND_ARG_TYPE_INFO(0, text, IS_STRING, 0)
	ZEND_ARG_OBJ_INFO(0, wrapping, Cb2\\LocalKey, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_class_Cb2_KeySeal_seal, 0, 2, IS_STRING, 0)
	ZEND_ARG_OBJ_INFO(0, to, Cb2\\RecipientPublicKey, 0)
	ZEND_ARG_OBJ_INFO(0, key, Cb2\\LocalKey, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_OBJ_INFO_EX(arginfo_class_Cb2_KeySeal_unseal, 0, 2, Cb2\\LocalKey, 0)
	ZEND_ARG_TYPE_INFO(0, text, IS_STRING, 0)
	ZEND_ARG_OBJ_INFO(0, by, Cb2\\RecipientKey, 0)
ZEND_END_ARG_INFO()

ZEND_METHOD(Cb2_LocalKey, __construct);
ZEND_METHOD(Cb2_LocalKey, generate);
ZEND_METHOD(Cb2_LocalKey, fromBytes);
ZEND_METHOD(Cb2_LocalKey, fromPaserk);
ZEND_METHOD(Cb2_LocalKey, toPaserk);
ZEND_METHOD(Cb2_LocalKey, paserkId);
ZEND_METHOD(Cb2_LocalKey, keyId);
ZEND_METHOD(Cb2_LocalKey, withKeyId);
ZEND_METHOD(Cb2_SecretKey, __construct);
ZEND_METHOD(Cb2_SecretKey, generate);
ZEND_METHOD(Cb2_SecretKey, fromBytes);
ZEND_METHOD(Cb2_SecretKey, fromPaserk);
ZEND_METHOD(Cb2_SecretKey, toPaserk);
ZEND_METHOD(Cb2_SecretKey, publicKey);
ZEND_METHOD(Cb2_SecretKey, keyId);
ZEND_METHOD(Cb2_SecretKey, withKeyId);
ZEND_METHOD(Cb2_PublicKey, __construct);
ZEND_METHOD(Cb2_PublicKey, fromBytes);
ZEND_METHOD(Cb2_PublicKey, fromPaserk);
ZEND_METHOD(Cb2_PublicKey, toPaserk);
ZEND_METHOD(Cb2_PublicKey, paserkId);
ZEND_METHOD(Cb2_PublicKey, keyId);
ZEND_METHOD(Cb2_PublicKey, withKeyId);
ZEND_METHOD(Cb2_RecipientKey, __construct);
ZEND_METHOD(Cb2_RecipientKey, generate);
ZEND_METHOD(Cb2_RecipientKey, fromBytes);
ZEND_METHOD(Cb2_RecipientKey, fromPaserk);
ZEND_METHOD(Cb2_RecipientKey, toPaserk);
ZEND_METHOD(Cb2_RecipientKey, publicKey);
ZEND_METHOD(Cb2_RecipientKey, paserkId);
ZEND_METHOD(Cb2_RecipientPublicKey, __construct);
ZEND_METHOD(Cb2_RecipientPublicKey, fromBytes);
ZEND_METHOD(Cb2_RecipientPublicKey, fromPaserk);
ZEND_METHOD(Cb2_RecipientPublicKey, toPaserk);
ZEND_METHOD(Cb2_RecipientPublicKey, paserkId);
ZEND_METHOD(Cb2_ClaimTable, __construct);
ZEND_METHOD(Cb2_ClaimTable, digest);
ZEND_METHOD(Cb2_Rules, __construct);
ZEND_METHOD(Cb2_Request, __construct);
ZEND_METHOD(Cb2_Token, seal);
ZEND_METHOD(Cb2_Token, sign);
ZEND_METHOD(Cb2_Token, open);
ZEND_METHOD(Cb2_Token, verify);
ZEND_METHOD(Cb2_Token, peekKeyId);
ZEND_METHOD(Cb2_Compact, seal);
ZEND_METHOD(Cb2_Compact, sign);
ZEND_METHOD(Cb2_Compact, open);
ZEND_METHOD(Cb2_Compact, verify);
ZEND_METHOD(Cb2_Compact, peekKeyDigest);
ZEND_METHOD(Cb2_Compact, keyDigest);
ZEND_METHOD(Cb2_RawToken, seal);
ZEND_METHOD(Cb2_RawToken, sign);
ZEND_METHOD(Cb2_RawToken, open);
ZEND_METHOD(Cb2_RawToken, verify);
ZEND_METHOD(Cb2_Holder, prove);
ZEND_METHOD(Cb2_Holder, normalizeTarget);
ZEND_METHOD(Cb2_KeyWrap, wrap);
ZEND_METHOD(Cb2_KeyWrap, unwrap);
ZEND_METHOD(Cb2_KeySeal, seal);
ZEND_METHOD(Cb2_KeySeal, unseal);

static const zend_function_entry class_Cb2_LocalKey_methods[] = {
	ZEND_ME(Cb2_LocalKey, __construct, arginfo_class_Cb2_LocalKey___construct, ZEND_ACC_PRIVATE)
	ZEND_ME(Cb2_LocalKey, generate, arginfo_class_Cb2_LocalKey_generate, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_ME(Cb2_LocalKey, fromBytes, arginfo_class_Cb2_LocalKey_fromBytes, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_ME(Cb2_LocalKey, fromPaserk, arginfo_class_Cb2_LocalKey_fromPaserk, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_ME(Cb2_LocalKey, toPaserk, arginfo_class_Cb2_LocalKey_toPaserk, ZEND_ACC_PUBLIC)
	ZEND_ME(Cb2_LocalKey, paserkId, arginfo_class_Cb2_LocalKey_paserkId, ZEND_ACC_PUBLIC)
	ZEND_ME(Cb2_LocalKey, keyId, arginfo_class_Cb2_LocalKey_keyId, ZEND_ACC_PUBLIC)
	ZEND_ME(Cb2_LocalKey, withKeyId, arginfo_class_Cb2_LocalKey_withKeyId, ZEND_ACC_PUBLIC)
	ZEND_FE_END
};

static const zend_function_entry class_Cb2_SecretKey_methods[] = {
	ZEND_ME(Cb2_SecretKey, __construct, arginfo_class_Cb2_SecretKey___construct, ZEND_ACC_PRIVATE)
	ZEND_ME(Cb2_SecretKey, generate, arginfo_class_Cb2_SecretKey_generate, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_ME(Cb2_SecretKey, fromBytes, arginfo_class_Cb2_SecretKey_fromBytes, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_ME(Cb2_SecretKey, fromPaserk, arginfo_class_Cb2_SecretKey_fromPaserk, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_ME(Cb2_SecretKey, toPaserk, arginfo_class_Cb2_SecretKey_toPaserk, ZEND_ACC_PUBLIC)
	ZEND_ME(Cb2_SecretKey, publicKey, arginfo_class_Cb2_SecretKey_publicKey, ZEND_ACC_PUBLIC)
	ZEND_ME(Cb2_SecretKey, keyId, arginfo_class_Cb2_SecretKey_keyId, ZEND_ACC_PUBLIC)
	ZEND_ME(Cb2_SecretKey, withKeyId, arginfo_class_Cb2_SecretKey_withKeyId, ZEND_ACC_PUBLIC)
	ZEND_FE_END
};

static const zend_function_entry class_Cb2_PublicKey_methods[] = {
	ZEND_ME(Cb2_PublicKey, __construct, arginfo_class_Cb2_PublicKey___construct, ZEND_ACC_PRIVATE)
	ZEND_ME(Cb2_PublicKey, fromBytes, arginfo_class_Cb2_PublicKey_fromBytes, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_ME(Cb2_PublicKey, fromPaserk, arginfo_class_Cb2_PublicKey_fromPaserk, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_ME(Cb2_PublicKey, toPaserk, arginfo_class_Cb2_PublicKey_toPaserk, ZEND_ACC_PUBLIC)
	ZEND_ME(Cb2_PublicKey, paserkId, arginfo_class_Cb2_PublicKey_paserkId, ZEND_ACC_PUBLIC)
	ZEND_ME(Cb2_PublicKey, keyId, arginfo_class_Cb2_PublicKey_keyId, ZEND_ACC_PUBLIC)
	ZEND_ME(Cb2_PublicKey, withKeyId, arginfo_class_Cb2_PublicKey_withKeyId, ZEND_ACC_PUBLIC)
	ZEND_FE_END
};

static const zend_function_entry class_Cb2_RecipientKey_methods[] = {
	ZEND_ME(Cb2_RecipientKey, __construct, arginfo_class_Cb2_RecipientKey___construct, ZEND_ACC_PRIVATE)
	ZEND_ME(Cb2_RecipientKey, generate, arginfo_class_Cb2_RecipientKey_generate, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_ME(Cb2_RecipientKey, fromBytes, arginfo_class_Cb2_RecipientKey_fromBytes, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_ME(Cb2_RecipientKey, fromPaserk, arginfo_class_Cb2_RecipientKey_fromPaserk, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_ME(Cb2_RecipientKey, toPaserk, arginfo_class_Cb2_RecipientKey_toPaserk, ZEND_ACC_PUBLIC)
	ZEND_ME(Cb2_RecipientKey, publicKey, arginfo_class_Cb2_RecipientKey_publicKey, ZEND_ACC_PUBLIC)
	ZEND_ME(Cb2_RecipientKey, paserkId, arginfo_class_Cb2_RecipientKey_paserkId, ZEND_ACC_PUBLIC)
	ZEND_FE_END
};

static const zend_function_entry class_Cb2_RecipientPublicKey_methods[] = {
	ZEND_ME(Cb2_RecipientPublicKey, __construct, arginfo_class_Cb2_RecipientPublicKey___construct, ZEND_ACC_PRIVATE)
	ZEND_ME(Cb2_RecipientPublicKey, fromBytes, arginfo_class_Cb2_RecipientPublicKey_fromBytes, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_ME(Cb2_RecipientPublicKey, fromPaserk, arginfo_class_Cb2_RecipientPublicKey_fromPaserk, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_ME(Cb2_RecipientPublicKey, toPaserk, arginfo_class_Cb2_RecipientPublicKey_toPaserk, ZEND_ACC_PUBLIC)
	ZEND_ME(Cb2_RecipientPublicKey, paserkId, arginfo_class_Cb2_RecipientPublicKey_paserkId, ZEND_ACC_PUBLIC)
	ZEND_FE_END
};

static const zend_function_entry class_Cb2_ClaimTable_methods[] = {
	ZEND_ME(Cb2_ClaimTable, __construct, arginfo_class_Cb2_ClaimTable___construct, ZEND_ACC_PUBLIC)
	ZEND_ME(Cb2_ClaimTable, digest, arginfo_class_Cb2_ClaimTable_digest, ZEND_ACC_PUBLIC)
	ZEND_FE_END
};

static const zend_function_entry class_Cb2_Rules_methods[] = {
	ZEND_ME(Cb2_Rules, __construct, arginfo_class_Cb2_Rules___construct, ZEND_ACC_PUBLIC)
	ZEND_FE_END
};

static const zend_function_entry class_Cb2_Request_methods[] = {
	ZEND_ME(Cb2_Request, __construct, arginfo_class_Cb2_Request___construct, ZEND_ACC_PUBLIC)
	ZEND_FE_END
};

static const zend_function_entry class_Cb2_Token_methods[] = {
	ZEND_ME(Cb2_Token, seal, arginfo_class_Cb2_Token_seal, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_ME(Cb2_Token, sign, arginfo_class_Cb2_Token_sign, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_ME(Cb2_Token, open, arginfo_class_Cb2_Token_open, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_ME(Cb2_Token, verify, arginfo_class_Cb2_Token_verify, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_ME(Cb2_Token, peekKeyId, arginfo_class_Cb2_Token_peekKeyId, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_FE_END
};

static const zend_function_entry class_Cb2_Compact_methods[] = {
	ZEND_ME(Cb2_Compact, seal, arginfo_class_Cb2_Compact_seal, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_ME(Cb2_Compact, sign, arginfo_class_Cb2_Compact_sign, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_ME(Cb2_Compact, open, arginfo_class_Cb2_Compact_open, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_ME(Cb2_Compact, verify, arginfo_class_Cb2_Compact_verify, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_ME(Cb2_Compact, peekKeyDigest, arginfo_class_Cb2_Compact_peekKeyDigest, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_ME(Cb2_Compact, keyDigest, arginfo_class_Cb2_Compact_keyDigest, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_FE_END
};

static const zend_function_entry class_Cb2_RawToken_methods[] = {
	ZEND_ME(Cb2_RawToken, seal, arginfo_class_Cb2_RawToken_seal, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_ME(Cb2_RawToken, sign, arginfo_class_Cb2_RawToken_sign, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_ME(Cb2_RawToken, open, arginfo_class_Cb2_RawToken_open, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_ME(Cb2_RawToken, verify, arginfo_class_Cb2_RawToken_verify, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_FE_END
};

static const zend_function_entry class_Cb2_Holder_methods[] = {
	ZEND_ME(Cb2_Holder, prove, arginfo_class_Cb2_Holder_prove, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_ME(Cb2_Holder, normalizeTarget, arginfo_class_Cb2_Holder_normalizeTarget, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_FE_END
};

static const zend_function_entry class_Cb2_KeyWrap_methods[] = {
	ZEND_ME(Cb2_KeyWrap, wrap, arginfo_class_Cb2_KeyWrap_wrap, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_ME(Cb2_KeyWrap, unwrap, arginfo_class_Cb2_KeyWrap_unwrap, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_FE_END
};

static const zend_function_entry class_Cb2_KeySeal_methods[] = {
	ZEND_ME(Cb2_KeySeal, seal, arginfo_class_Cb2_KeySeal_seal, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_ME(Cb2_KeySeal, unseal, arginfo_class_Cb2_KeySeal_unseal, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_FE_END
};

static zend_class_entry *register_class_Cb2_Cb2Exception(zend_class_entry *class_entry_RuntimeException)
{
	zend_class_entry ce, *class_entry;

	INIT_NS_CLASS_ENTRY(ce, "Cb2", "Cb2Exception", NULL);
#if (PHP_VERSION_ID >= 80400)
	class_entry = zend_register_internal_class_with_flags(&ce, class_entry_RuntimeException, ZEND_ACC_FINAL);
#else
	class_entry = zend_register_internal_class_ex(&ce, class_entry_RuntimeException);
	class_entry->ce_flags |= ZEND_ACC_FINAL;
#endif

	zval property_name_default_value;
	ZVAL_UNDEF(&property_name_default_value);
	zend_string *property_name_name = zend_string_init("name", sizeof("name") - 1, 1);
	zend_declare_typed_property(class_entry, property_name_name, &property_name_default_value, ZEND_ACC_PUBLIC|ZEND_ACC_READONLY, NULL, (zend_type) ZEND_TYPE_INIT_MASK(MAY_BE_STRING));
	zend_string_release(property_name_name);

	return class_entry;
}

static zend_class_entry *register_class_Cb2_LocalKey(void)
{
	zend_class_entry ce, *class_entry;

	INIT_NS_CLASS_ENTRY(ce, "Cb2", "LocalKey", class_Cb2_LocalKey_methods);
#if (PHP_VERSION_ID >= 80400)
	class_entry = zend_register_internal_class_with_flags(&ce, NULL, ZEND_ACC_FINAL|ZEND_ACC_NO_DYNAMIC_PROPERTIES|ZEND_ACC_NOT_SERIALIZABLE);
#else
	class_entry = zend_register_internal_class_ex(&ce, NULL);
	class_entry->ce_flags |= ZEND_ACC_FINAL|ZEND_ACC_NO_DYNAMIC_PROPERTIES|ZEND_ACC_NOT_SERIALIZABLE;
#endif


	zend_add_parameter_attribute(zend_hash_str_find_ptr(&class_entry->function_table, "frombytes", sizeof("frombytes") - 1), 0, ZSTR_KNOWN(ZEND_STR_SENSITIVEPARAMETER), 0);

	zend_add_parameter_attribute(zend_hash_str_find_ptr(&class_entry->function_table, "frompaserk", sizeof("frompaserk") - 1), 0, ZSTR_KNOWN(ZEND_STR_SENSITIVEPARAMETER), 0);

	return class_entry;
}

static zend_class_entry *register_class_Cb2_SecretKey(void)
{
	zend_class_entry ce, *class_entry;

	INIT_NS_CLASS_ENTRY(ce, "Cb2", "SecretKey", class_Cb2_SecretKey_methods);
#if (PHP_VERSION_ID >= 80400)
	class_entry = zend_register_internal_class_with_flags(&ce, NULL, ZEND_ACC_FINAL|ZEND_ACC_NO_DYNAMIC_PROPERTIES|ZEND_ACC_NOT_SERIALIZABLE);
#else
	class_entry = zend_register_internal_class_ex(&ce, NULL);
	class_entry->ce_flags |= ZEND_ACC_FINAL|ZEND_ACC_NO_DYNAMIC_PROPERTIES|ZEND_ACC_NOT_SERIALIZABLE;
#endif


	zend_add_parameter_attribute(zend_hash_str_find_ptr(&class_entry->function_table, "frombytes", sizeof("frombytes") - 1), 0, ZSTR_KNOWN(ZEND_STR_SENSITIVEPARAMETER), 0);

	zend_add_parameter_attribute(zend_hash_str_find_ptr(&class_entry->function_table, "frompaserk", sizeof("frompaserk") - 1), 0, ZSTR_KNOWN(ZEND_STR_SENSITIVEPARAMETER), 0);

	return class_entry;
}

static zend_class_entry *register_class_Cb2_PublicKey(void)
{
	zend_class_entry ce, *class_entry;

	INIT_NS_CLASS_ENTRY(ce, "Cb2", "PublicKey", class_Cb2_PublicKey_methods);
#if (PHP_VERSION_ID >= 80400)
	class_entry = zend_register_internal_class_with_flags(&ce, NULL, ZEND_ACC_FINAL|ZEND_ACC_NO_DYNAMIC_PROPERTIES|ZEND_ACC_NOT_SERIALIZABLE);
#else
	class_entry = zend_register_internal_class_ex(&ce, NULL);
	class_entry->ce_flags |= ZEND_ACC_FINAL|ZEND_ACC_NO_DYNAMIC_PROPERTIES|ZEND_ACC_NOT_SERIALIZABLE;
#endif

	return class_entry;
}

static zend_class_entry *register_class_Cb2_RecipientKey(void)
{
	zend_class_entry ce, *class_entry;

	INIT_NS_CLASS_ENTRY(ce, "Cb2", "RecipientKey", class_Cb2_RecipientKey_methods);
#if (PHP_VERSION_ID >= 80400)
	class_entry = zend_register_internal_class_with_flags(&ce, NULL, ZEND_ACC_FINAL|ZEND_ACC_NO_DYNAMIC_PROPERTIES|ZEND_ACC_NOT_SERIALIZABLE);
#else
	class_entry = zend_register_internal_class_ex(&ce, NULL);
	class_entry->ce_flags |= ZEND_ACC_FINAL|ZEND_ACC_NO_DYNAMIC_PROPERTIES|ZEND_ACC_NOT_SERIALIZABLE;
#endif


	zend_add_parameter_attribute(zend_hash_str_find_ptr(&class_entry->function_table, "frombytes", sizeof("frombytes") - 1), 0, ZSTR_KNOWN(ZEND_STR_SENSITIVEPARAMETER), 0);

	zend_add_parameter_attribute(zend_hash_str_find_ptr(&class_entry->function_table, "frompaserk", sizeof("frompaserk") - 1), 0, ZSTR_KNOWN(ZEND_STR_SENSITIVEPARAMETER), 0);

	return class_entry;
}

static zend_class_entry *register_class_Cb2_RecipientPublicKey(void)
{
	zend_class_entry ce, *class_entry;

	INIT_NS_CLASS_ENTRY(ce, "Cb2", "RecipientPublicKey", class_Cb2_RecipientPublicKey_methods);
#if (PHP_VERSION_ID >= 80400)
	class_entry = zend_register_internal_class_with_flags(&ce, NULL, ZEND_ACC_FINAL|ZEND_ACC_NO_DYNAMIC_PROPERTIES|ZEND_ACC_NOT_SERIALIZABLE);
#else
	class_entry = zend_register_internal_class_ex(&ce, NULL);
	class_entry->ce_flags |= ZEND_ACC_FINAL|ZEND_ACC_NO_DYNAMIC_PROPERTIES|ZEND_ACC_NOT_SERIALIZABLE;
#endif

	return class_entry;
}

static zend_class_entry *register_class_Cb2_ClaimTable(void)
{
	zend_class_entry ce, *class_entry;

	INIT_NS_CLASS_ENTRY(ce, "Cb2", "ClaimTable", class_Cb2_ClaimTable_methods);
#if (PHP_VERSION_ID >= 80400)
	class_entry = zend_register_internal_class_with_flags(&ce, NULL, ZEND_ACC_FINAL|ZEND_ACC_NO_DYNAMIC_PROPERTIES|ZEND_ACC_NOT_SERIALIZABLE);
#else
	class_entry = zend_register_internal_class_ex(&ce, NULL);
	class_entry->ce_flags |= ZEND_ACC_FINAL|ZEND_ACC_NO_DYNAMIC_PROPERTIES|ZEND_ACC_NOT_SERIALIZABLE;
#endif

	return class_entry;
}

static zend_class_entry *register_class_Cb2_Rules(void)
{
	zend_class_entry ce, *class_entry;

	INIT_NS_CLASS_ENTRY(ce, "Cb2", "Rules", class_Cb2_Rules_methods);
#if (PHP_VERSION_ID >= 80400)
	class_entry = zend_register_internal_class_with_flags(&ce, NULL, ZEND_ACC_FINAL|ZEND_ACC_NOT_SERIALIZABLE);
#else
	class_entry = zend_register_internal_class_ex(&ce, NULL);
	class_entry->ce_flags |= ZEND_ACC_FINAL|ZEND_ACC_NOT_SERIALIZABLE;
#endif

	zval property_issuer_default_value;
	ZVAL_UNDEF(&property_issuer_default_value);
	zend_string *property_issuer_name = zend_string_init("issuer", sizeof("issuer") - 1, 1);
	zend_declare_typed_property(class_entry, property_issuer_name, &property_issuer_default_value, ZEND_ACC_PUBLIC|ZEND_ACC_READONLY, NULL, (zend_type) ZEND_TYPE_INIT_MASK(MAY_BE_STRING|MAY_BE_NULL));
	zend_string_release(property_issuer_name);

	zval property_audience_default_value;
	ZVAL_UNDEF(&property_audience_default_value);
	zend_string *property_audience_name = zend_string_init("audience", sizeof("audience") - 1, 1);
	zend_declare_typed_property(class_entry, property_audience_name, &property_audience_default_value, ZEND_ACC_PUBLIC|ZEND_ACC_READONLY, NULL, (zend_type) ZEND_TYPE_INIT_MASK(MAY_BE_STRING|MAY_BE_NULL));
	zend_string_release(property_audience_name);

	zval property_subject_default_value;
	ZVAL_UNDEF(&property_subject_default_value);
	zend_string *property_subject_name = zend_string_init("subject", sizeof("subject") - 1, 1);
	zend_declare_typed_property(class_entry, property_subject_name, &property_subject_default_value, ZEND_ACC_PUBLIC|ZEND_ACC_READONLY, NULL, (zend_type) ZEND_TYPE_INIT_MASK(MAY_BE_STRING|MAY_BE_NULL));
	zend_string_release(property_subject_name);

	zval property_allowAnyIssuer_default_value;
	ZVAL_UNDEF(&property_allowAnyIssuer_default_value);
	zend_string *property_allowAnyIssuer_name = zend_string_init("allowAnyIssuer", sizeof("allowAnyIssuer") - 1, 1);
	zend_declare_typed_property(class_entry, property_allowAnyIssuer_name, &property_allowAnyIssuer_default_value, ZEND_ACC_PUBLIC|ZEND_ACC_READONLY, NULL, (zend_type) ZEND_TYPE_INIT_MASK(MAY_BE_BOOL));
	zend_string_release(property_allowAnyIssuer_name);

	zval property_allowAnyAudience_default_value;
	ZVAL_UNDEF(&property_allowAnyAudience_default_value);
	zend_string *property_allowAnyAudience_name = zend_string_init("allowAnyAudience", sizeof("allowAnyAudience") - 1, 1);
	zend_declare_typed_property(class_entry, property_allowAnyAudience_name, &property_allowAnyAudience_default_value, ZEND_ACC_PUBLIC|ZEND_ACC_READONLY, NULL, (zend_type) ZEND_TYPE_INIT_MASK(MAY_BE_BOOL));
	zend_string_release(property_allowAnyAudience_name);

	zval property_requireExp_default_value;
	ZVAL_UNDEF(&property_requireExp_default_value);
	zend_string *property_requireExp_name = zend_string_init("requireExp", sizeof("requireExp") - 1, 1);
	zend_declare_typed_property(class_entry, property_requireExp_name, &property_requireExp_default_value, ZEND_ACC_PUBLIC|ZEND_ACC_READONLY, NULL, (zend_type) ZEND_TYPE_INIT_MASK(MAY_BE_BOOL));
	zend_string_release(property_requireExp_name);

	zval property_now_default_value;
	ZVAL_UNDEF(&property_now_default_value);
	zend_string *property_now_name = zend_string_init("now", sizeof("now") - 1, 1);
	zend_declare_typed_property(class_entry, property_now_name, &property_now_default_value, ZEND_ACC_PUBLIC|ZEND_ACC_READONLY, NULL, (zend_type) ZEND_TYPE_INIT_MASK(MAY_BE_LONG|MAY_BE_NULL));
	zend_string_release(property_now_name);

	zval property_clockSkew_default_value;
	ZVAL_UNDEF(&property_clockSkew_default_value);
	zend_string *property_clockSkew_name = zend_string_init("clockSkew", sizeof("clockSkew") - 1, 1);
	zend_declare_typed_property(class_entry, property_clockSkew_name, &property_clockSkew_default_value, ZEND_ACC_PUBLIC|ZEND_ACC_READONLY, NULL, (zend_type) ZEND_TYPE_INIT_MASK(MAY_BE_LONG));
	zend_string_release(property_clockSkew_name);

	zval property_maxLifetime_default_value;
	ZVAL_UNDEF(&property_maxLifetime_default_value);
	zend_string *property_maxLifetime_name = zend_string_init("maxLifetime", sizeof("maxLifetime") - 1, 1);
	zend_declare_typed_property(class_entry, property_maxLifetime_name, &property_maxLifetime_default_value, ZEND_ACC_PUBLIC|ZEND_ACC_READONLY, NULL, (zend_type) ZEND_TYPE_INIT_MASK(MAY_BE_LONG|MAY_BE_NULL));
	zend_string_release(property_maxLifetime_name);

	zval property_maxTokenBytes_default_value;
	ZVAL_UNDEF(&property_maxTokenBytes_default_value);
	zend_string *property_maxTokenBytes_name = zend_string_init("maxTokenBytes", sizeof("maxTokenBytes") - 1, 1);
	zend_declare_typed_property(class_entry, property_maxTokenBytes_name, &property_maxTokenBytes_default_value, ZEND_ACC_PUBLIC|ZEND_ACC_READONLY, NULL, (zend_type) ZEND_TYPE_INIT_MASK(MAY_BE_LONG|MAY_BE_NULL));
	zend_string_release(property_maxTokenBytes_name);

	zval property_replay_default_value;
	ZVAL_UNDEF(&property_replay_default_value);
	zend_string *property_replay_name = zend_string_init("replay", sizeof("replay") - 1, 1);
	zend_string *property_replay_class_Closure = zend_string_init("Closure", sizeof("Closure")-1, 1);
	zend_declare_typed_property(class_entry, property_replay_name, &property_replay_default_value, ZEND_ACC_PUBLIC|ZEND_ACC_READONLY, NULL, (zend_type) ZEND_TYPE_INIT_CLASS(property_replay_class_Closure, 0, MAY_BE_NULL));
	zend_string_release(property_replay_name);

	zval property_seenJti_default_value;
	ZVAL_UNDEF(&property_seenJti_default_value);
	zend_string *property_seenJti_name = zend_string_init("seenJti", sizeof("seenJti") - 1, 1);
	zend_declare_typed_property(class_entry, property_seenJti_name, &property_seenJti_default_value, ZEND_ACC_PUBLIC|ZEND_ACC_READONLY, NULL, (zend_type) ZEND_TYPE_INIT_MASK(MAY_BE_ARRAY|MAY_BE_NULL));
	zend_string_release(property_seenJti_name);

	zval property_requireCnf_default_value;
	ZVAL_UNDEF(&property_requireCnf_default_value);
	zend_string *property_requireCnf_name = zend_string_init("requireCnf", sizeof("requireCnf") - 1, 1);
	zend_declare_typed_property(class_entry, property_requireCnf_name, &property_requireCnf_default_value, ZEND_ACC_PUBLIC|ZEND_ACC_READONLY, NULL, (zend_type) ZEND_TYPE_INIT_MASK(MAY_BE_BOOL));
	zend_string_release(property_requireCnf_name);

	zval property_ignoreCnf_default_value;
	ZVAL_UNDEF(&property_ignoreCnf_default_value);
	zend_string *property_ignoreCnf_name = zend_string_init("ignoreCnf", sizeof("ignoreCnf") - 1, 1);
	zend_declare_typed_property(class_entry, property_ignoreCnf_name, &property_ignoreCnf_default_value, ZEND_ACC_PUBLIC|ZEND_ACC_READONLY, NULL, (zend_type) ZEND_TYPE_INIT_MASK(MAY_BE_BOOL));
	zend_string_release(property_ignoreCnf_name);

	zval property_proof_default_value;
	ZVAL_UNDEF(&property_proof_default_value);
	zend_string *property_proof_name = zend_string_init("proof", sizeof("proof") - 1, 1);
	zend_declare_typed_property(class_entry, property_proof_name, &property_proof_default_value, ZEND_ACC_PUBLIC|ZEND_ACC_READONLY, NULL, (zend_type) ZEND_TYPE_INIT_MASK(MAY_BE_STRING|MAY_BE_NULL));
	zend_string_release(property_proof_name);

	zval property_request_default_value;
	ZVAL_UNDEF(&property_request_default_value);
	zend_string *property_request_name = zend_string_init("request", sizeof("request") - 1, 1);
	zend_string *property_request_class_Cb2_Request = zend_string_init("Cb2\\Request", sizeof("Cb2\\Request")-1, 1);
	zend_declare_typed_property(class_entry, property_request_name, &property_request_default_value, ZEND_ACC_PUBLIC|ZEND_ACC_READONLY, NULL, (zend_type) ZEND_TYPE_INIT_CLASS(property_request_class_Cb2_Request, 0, MAY_BE_NULL));
	zend_string_release(property_request_name);

	zval property_proofLifetime_default_value;
	ZVAL_UNDEF(&property_proofLifetime_default_value);
	zend_string *property_proofLifetime_name = zend_string_init("proofLifetime", sizeof("proofLifetime") - 1, 1);
	zend_declare_typed_property(class_entry, property_proofLifetime_name, &property_proofLifetime_default_value, ZEND_ACC_PUBLIC|ZEND_ACC_READONLY, NULL, (zend_type) ZEND_TYPE_INIT_MASK(MAY_BE_LONG|MAY_BE_NULL));
	zend_string_release(property_proofLifetime_name);

	zval property_proofReplay_default_value;
	ZVAL_UNDEF(&property_proofReplay_default_value);
	zend_string *property_proofReplay_name = zend_string_init("proofReplay", sizeof("proofReplay") - 1, 1);
	zend_string *property_proofReplay_class_Closure = zend_string_init("Closure", sizeof("Closure")-1, 1);
	zend_declare_typed_property(class_entry, property_proofReplay_name, &property_proofReplay_default_value, ZEND_ACC_PUBLIC|ZEND_ACC_READONLY, NULL, (zend_type) ZEND_TYPE_INIT_CLASS(property_proofReplay_class_Closure, 0, MAY_BE_NULL));
	zend_string_release(property_proofReplay_name);

	zval property_proofSeenJti_default_value;
	ZVAL_UNDEF(&property_proofSeenJti_default_value);
	zend_string *property_proofSeenJti_name = zend_string_init("proofSeenJti", sizeof("proofSeenJti") - 1, 1);
	zend_declare_typed_property(class_entry, property_proofSeenJti_name, &property_proofSeenJti_default_value, ZEND_ACC_PUBLIC|ZEND_ACC_READONLY, NULL, (zend_type) ZEND_TYPE_INIT_MASK(MAY_BE_ARRAY|MAY_BE_NULL));
	zend_string_release(property_proofSeenJti_name);

	return class_entry;
}

static zend_class_entry *register_class_Cb2_Request(void)
{
	zend_class_entry ce, *class_entry;

	INIT_NS_CLASS_ENTRY(ce, "Cb2", "Request", class_Cb2_Request_methods);
#if (PHP_VERSION_ID >= 80400)
	class_entry = zend_register_internal_class_with_flags(&ce, NULL, ZEND_ACC_FINAL);
#else
	class_entry = zend_register_internal_class_ex(&ce, NULL);
	class_entry->ce_flags |= ZEND_ACC_FINAL;
#endif

	zval property_method_default_value;
	ZVAL_UNDEF(&property_method_default_value);
	zend_string *property_method_name = zend_string_init("method", sizeof("method") - 1, 1);
	zend_declare_typed_property(class_entry, property_method_name, &property_method_default_value, ZEND_ACC_PUBLIC|ZEND_ACC_READONLY, NULL, (zend_type) ZEND_TYPE_INIT_MASK(MAY_BE_STRING));
	zend_string_release(property_method_name);

	zval property_target_default_value;
	ZVAL_UNDEF(&property_target_default_value);
	zend_string *property_target_name = zend_string_init("target", sizeof("target") - 1, 1);
	zend_declare_typed_property(class_entry, property_target_name, &property_target_default_value, ZEND_ACC_PUBLIC|ZEND_ACC_READONLY, NULL, (zend_type) ZEND_TYPE_INIT_MASK(MAY_BE_STRING));
	zend_string_release(property_target_name);

	zval property_nonce_default_value;
	ZVAL_UNDEF(&property_nonce_default_value);
	zend_string *property_nonce_name = zend_string_init("nonce", sizeof("nonce") - 1, 1);
	zend_declare_typed_property(class_entry, property_nonce_name, &property_nonce_default_value, ZEND_ACC_PUBLIC|ZEND_ACC_READONLY, NULL, (zend_type) ZEND_TYPE_INIT_MASK(MAY_BE_STRING|MAY_BE_NULL));
	zend_string_release(property_nonce_name);

	return class_entry;
}

static zend_class_entry *register_class_Cb2_Token(void)
{
	zend_class_entry ce, *class_entry;

	INIT_NS_CLASS_ENTRY(ce, "Cb2", "Token", class_Cb2_Token_methods);
#if (PHP_VERSION_ID >= 80400)
	class_entry = zend_register_internal_class_with_flags(&ce, NULL, ZEND_ACC_FINAL);
#else
	class_entry = zend_register_internal_class_ex(&ce, NULL);
	class_entry->ce_flags |= ZEND_ACC_FINAL;
#endif

	return class_entry;
}

static zend_class_entry *register_class_Cb2_Compact(void)
{
	zend_class_entry ce, *class_entry;

	INIT_NS_CLASS_ENTRY(ce, "Cb2", "Compact", class_Cb2_Compact_methods);
#if (PHP_VERSION_ID >= 80400)
	class_entry = zend_register_internal_class_with_flags(&ce, NULL, ZEND_ACC_FINAL);
#else
	class_entry = zend_register_internal_class_ex(&ce, NULL);
	class_entry->ce_flags |= ZEND_ACC_FINAL;
#endif

	return class_entry;
}

static zend_class_entry *register_class_Cb2_RawToken(void)
{
	zend_class_entry ce, *class_entry;

	INIT_NS_CLASS_ENTRY(ce, "Cb2", "RawToken", class_Cb2_RawToken_methods);
#if (PHP_VERSION_ID >= 80400)
	class_entry = zend_register_internal_class_with_flags(&ce, NULL, ZEND_ACC_FINAL);
#else
	class_entry = zend_register_internal_class_ex(&ce, NULL);
	class_entry->ce_flags |= ZEND_ACC_FINAL;
#endif


	zend_add_parameter_attribute(zend_hash_str_find_ptr(&class_entry->function_table, "seal", sizeof("seal") - 1), 1, ZSTR_KNOWN(ZEND_STR_SENSITIVEPARAMETER), 0);

	return class_entry;
}

static zend_class_entry *register_class_Cb2_Holder(void)
{
	zend_class_entry ce, *class_entry;

	INIT_NS_CLASS_ENTRY(ce, "Cb2", "Holder", class_Cb2_Holder_methods);
#if (PHP_VERSION_ID >= 80400)
	class_entry = zend_register_internal_class_with_flags(&ce, NULL, ZEND_ACC_FINAL);
#else
	class_entry = zend_register_internal_class_ex(&ce, NULL);
	class_entry->ce_flags |= ZEND_ACC_FINAL;
#endif

	return class_entry;
}

static zend_class_entry *register_class_Cb2_KeyWrap(void)
{
	zend_class_entry ce, *class_entry;

	INIT_NS_CLASS_ENTRY(ce, "Cb2", "KeyWrap", class_Cb2_KeyWrap_methods);
#if (PHP_VERSION_ID >= 80400)
	class_entry = zend_register_internal_class_with_flags(&ce, NULL, ZEND_ACC_FINAL);
#else
	class_entry = zend_register_internal_class_ex(&ce, NULL);
	class_entry->ce_flags |= ZEND_ACC_FINAL;
#endif

	return class_entry;
}

static zend_class_entry *register_class_Cb2_KeySeal(void)
{
	zend_class_entry ce, *class_entry;

	INIT_NS_CLASS_ENTRY(ce, "Cb2", "KeySeal", class_Cb2_KeySeal_methods);
#if (PHP_VERSION_ID >= 80400)
	class_entry = zend_register_internal_class_with_flags(&ce, NULL, ZEND_ACC_FINAL);
#else
	class_entry = zend_register_internal_class_ex(&ce, NULL);
	class_entry->ce_flags |= ZEND_ACC_FINAL;
#endif

	return class_entry;
}
