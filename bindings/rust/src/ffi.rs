//! The C functions of the engine, as `bindings/c/include/cb2_c.h` declares them.
//!
//! # Safety
//!
//! Every call in this crate keeps to these rules, which make it sound:
//!
//! - A pointer to text or bytes goes with the length of that same slice. The
//!   engine reads it during the call and keeps none of it.
//! - A handle belongs to one Rust value, which frees it once, when dropped. It
//!   may be used from any thread. Functions that take it as const may run at the
//!   same time; those that change it are behind `&mut self`.
//! - An `out` is a place for one pointer or handle. On success the engine gives
//!   it to the caller, who takes it over with its length; text ends in a NUL and
//!   is UTF-8.
//! - What goes to a callback as `user` lives as long as the call, and the id the
//!   callback gets is lent only for its own duration.

use std::ffi::{c_char, c_int, c_void};

macro_rules! handles {
    ($($name:ident)*) => {
        $(
            #[repr(C)]
            pub(crate) struct $name {
                _private: [u8; 0],
            }
        )*
    };
}

handles!(LocalKey SecretKey PublicKey RecipientKey RecipientPublicKey ClaimTable);

pub(crate) type ReplayFn = unsafe extern "C" fn(user: *mut c_void, jti: *const c_char, len: usize) -> c_int;

#[cfg_attr(windows, link(name = "cb2_c", kind = "raw-dylib"))]
unsafe extern "C" {
    pub(crate) safe fn cb2_version() -> *const c_char;
    pub(crate) fn cb2_free(p: *mut c_void);
    pub(crate) fn cb2_free_secret(s: *mut c_char);
    pub(crate) fn cb2_free_wiped(p: *mut c_void, len: usize);

    pub(crate) fn cb2_local_key_generate(out: *mut *mut LocalKey) -> c_int;
    pub(crate) fn cb2_local_key_from_bytes(bytes: *const u8, len: usize, out: *mut *mut LocalKey) -> c_int;
    pub(crate) fn cb2_local_key_from_paserk(text: *const c_char, len: usize, out: *mut *mut LocalKey) -> c_int;
    pub(crate) fn cb2_local_key_to_paserk(key: *const LocalKey) -> *mut c_char;
    pub(crate) fn cb2_local_key_paserk_id(key: *const LocalKey) -> *mut c_char;
    pub(crate) fn cb2_local_key_key_id(key: *const LocalKey) -> *mut c_char;
    pub(crate) fn cb2_local_key_set_key_id(key: *mut LocalKey, id: *const c_char, len: usize) -> c_int;
    pub(crate) fn cb2_local_key_clear_key_id(key: *mut LocalKey);
    pub(crate) fn cb2_local_key_free(key: *mut LocalKey);

    pub(crate) fn cb2_secret_key_generate(out: *mut *mut SecretKey) -> c_int;
    pub(crate) fn cb2_secret_key_from_bytes(bytes: *const u8, len: usize, out: *mut *mut SecretKey) -> c_int;
    pub(crate) fn cb2_secret_key_from_paserk(text: *const c_char, len: usize, out: *mut *mut SecretKey) -> c_int;
    pub(crate) fn cb2_secret_key_to_paserk(key: *const SecretKey) -> *mut c_char;
    pub(crate) fn cb2_secret_key_public_key(key: *const SecretKey, out: *mut *mut PublicKey) -> c_int;
    pub(crate) fn cb2_secret_key_key_id(key: *const SecretKey) -> *mut c_char;
    pub(crate) fn cb2_secret_key_set_key_id(key: *mut SecretKey, id: *const c_char, len: usize) -> c_int;
    pub(crate) fn cb2_secret_key_clear_key_id(key: *mut SecretKey);
    pub(crate) fn cb2_secret_key_free(key: *mut SecretKey);

    pub(crate) fn cb2_public_key_from_bytes(bytes: *const u8, len: usize, out: *mut *mut PublicKey) -> c_int;
    pub(crate) fn cb2_public_key_from_paserk(text: *const c_char, len: usize, out: *mut *mut PublicKey) -> c_int;
    pub(crate) fn cb2_public_key_to_paserk(key: *const PublicKey) -> *mut c_char;
    pub(crate) fn cb2_public_key_paserk_id(key: *const PublicKey) -> *mut c_char;
    pub(crate) fn cb2_public_key_key_id(key: *const PublicKey) -> *mut c_char;
    pub(crate) fn cb2_public_key_set_key_id(key: *mut PublicKey, id: *const c_char, len: usize) -> c_int;
    pub(crate) fn cb2_public_key_clear_key_id(key: *mut PublicKey);
    pub(crate) fn cb2_public_key_free(key: *mut PublicKey);

    pub(crate) fn cb2_recipient_key_generate(out: *mut *mut RecipientKey) -> c_int;
    pub(crate) fn cb2_recipient_key_from_bytes(bytes: *const u8, len: usize, out: *mut *mut RecipientKey) -> c_int;
    pub(crate) fn cb2_recipient_key_from_paserk(text: *const c_char, len: usize, out: *mut *mut RecipientKey) -> c_int;
    pub(crate) fn cb2_recipient_key_to_paserk(key: *const RecipientKey) -> *mut c_char;
    pub(crate) fn cb2_recipient_key_public_key(key: *const RecipientKey, out: *mut *mut RecipientPublicKey) -> c_int;
    pub(crate) fn cb2_recipient_key_paserk_id(key: *const RecipientKey) -> *mut c_char;
    pub(crate) fn cb2_recipient_key_free(key: *mut RecipientKey);

    pub(crate) fn cb2_recipient_public_key_from_bytes(
        bytes: *const u8,
        len: usize,
        out: *mut *mut RecipientPublicKey,
    ) -> c_int;
    pub(crate) fn cb2_recipient_public_key_from_paserk(
        text: *const c_char,
        len: usize,
        out: *mut *mut RecipientPublicKey,
    ) -> c_int;
    pub(crate) fn cb2_recipient_public_key_to_paserk(key: *const RecipientPublicKey) -> *mut c_char;
    pub(crate) fn cb2_recipient_public_key_paserk_id(key: *const RecipientPublicKey) -> *mut c_char;
    pub(crate) fn cb2_recipient_public_key_free(key: *mut RecipientPublicKey);

    pub(crate) fn cb2_local_seal(
        key: *const LocalKey,
        msg: *const u8,
        msg_len: usize,
        footer: *const u8,
        footer_len: usize,
        implicit: *const u8,
        implicit_len: usize,
        out: *mut *mut c_char,
        out_len: *mut usize,
    ) -> c_int;
    pub(crate) fn cb2_local_open(
        key: *const LocalKey,
        token: *const c_char,
        token_len: usize,
        footer: *const u8,
        footer_len: usize,
        implicit: *const u8,
        implicit_len: usize,
        max_token_bytes: usize,
        out: *mut *mut u8,
        out_len: *mut usize,
    ) -> c_int;
    pub(crate) fn cb2_public_sign(
        key: *const SecretKey,
        msg: *const u8,
        msg_len: usize,
        footer: *const u8,
        footer_len: usize,
        implicit: *const u8,
        implicit_len: usize,
        out: *mut *mut c_char,
        out_len: *mut usize,
    ) -> c_int;
    pub(crate) fn cb2_public_verify(
        key: *const PublicKey,
        token: *const c_char,
        token_len: usize,
        footer: *const u8,
        footer_len: usize,
        implicit: *const u8,
        implicit_len: usize,
        max_token_bytes: usize,
        out: *mut *mut u8,
        out_len: *mut usize,
    ) -> c_int;

    pub(crate) fn cb2_token_seal(
        key: *const LocalKey,
        claims: *const c_char,
        claims_len: usize,
        implicit: *const u8,
        implicit_len: usize,
        out: *mut *mut c_char,
        out_len: *mut usize,
    ) -> c_int;
    pub(crate) fn cb2_token_sign(
        key: *const SecretKey,
        claims: *const c_char,
        claims_len: usize,
        implicit: *const u8,
        implicit_len: usize,
        out: *mut *mut c_char,
        out_len: *mut usize,
    ) -> c_int;
    pub(crate) fn cb2_token_open(
        key: *const LocalKey,
        token: *const c_char,
        token_len: usize,
        rules: *const c_char,
        rules_len: usize,
        implicit: *const u8,
        implicit_len: usize,
        replay: Option<ReplayFn>,
        proof_replay: Option<ReplayFn>,
        user: *mut c_void,
        out: *mut *mut c_char,
        out_len: *mut usize,
    ) -> c_int;
    pub(crate) fn cb2_token_verify(
        key: *const PublicKey,
        token: *const c_char,
        token_len: usize,
        rules: *const c_char,
        rules_len: usize,
        implicit: *const u8,
        implicit_len: usize,
        replay: Option<ReplayFn>,
        proof_replay: Option<ReplayFn>,
        user: *mut c_void,
        out: *mut *mut c_char,
        out_len: *mut usize,
    ) -> c_int;
    pub(crate) fn cb2_peek_key_id(token: *const c_char, token_len: usize, out: *mut *mut c_char) -> c_int;

    pub(crate) fn cb2_compact_peek_key_digest(token: *const c_char, token_len: usize, out: *mut *mut u8) -> c_int;
    pub(crate) fn cb2_compact_key_digest(id: *const c_char, len: usize, out: *mut *mut u8) -> c_int;
    pub(crate) fn cb2_claim_table_from_json(entries: *const c_char, len: usize, out: *mut *mut ClaimTable) -> c_int;
    pub(crate) fn cb2_claim_table_digest(table: *const ClaimTable, out: *mut *mut u8) -> c_int;
    pub(crate) fn cb2_claim_table_free(table: *mut ClaimTable);
    pub(crate) fn cb2_compact_seal_with_table(
        key: *const LocalKey,
        table: *const ClaimTable,
        claims: *const c_char,
        claims_len: usize,
        implicit: *const u8,
        implicit_len: usize,
        out: *mut *mut c_char,
        out_len: *mut usize,
    ) -> c_int;
    pub(crate) fn cb2_compact_sign_with_table(
        key: *const SecretKey,
        table: *const ClaimTable,
        claims: *const c_char,
        claims_len: usize,
        implicit: *const u8,
        implicit_len: usize,
        out: *mut *mut c_char,
        out_len: *mut usize,
    ) -> c_int;
    pub(crate) fn cb2_compact_open_with_table(
        key: *const LocalKey,
        table: *const ClaimTable,
        token: *const c_char,
        token_len: usize,
        rules: *const c_char,
        rules_len: usize,
        implicit: *const u8,
        implicit_len: usize,
        replay: Option<ReplayFn>,
        proof_replay: Option<ReplayFn>,
        user: *mut c_void,
        out: *mut *mut c_char,
        out_len: *mut usize,
    ) -> c_int;
    pub(crate) fn cb2_compact_verify_with_table(
        key: *const PublicKey,
        table: *const ClaimTable,
        token: *const c_char,
        token_len: usize,
        rules: *const c_char,
        rules_len: usize,
        implicit: *const u8,
        implicit_len: usize,
        replay: Option<ReplayFn>,
        proof_replay: Option<ReplayFn>,
        user: *mut c_void,
        out: *mut *mut c_char,
        out_len: *mut usize,
    ) -> c_int;

    pub(crate) fn cb2_holder_prove(
        client: *const SecretKey,
        htm: *const c_char,
        htm_len: usize,
        htu: *const c_char,
        htu_len: usize,
        nonce: *const c_char,
        nonce_len: usize,
        access_token: *const c_char,
        access_len: usize,
        jti: *const c_char,
        jti_len: usize,
        now: i64,
        lifetime: i64,
        out: *mut *mut c_char,
        out_len: *mut usize,
    ) -> c_int;
    pub(crate) fn cb2_holder_prove_local(
        proof_key: *const LocalKey,
        htm: *const c_char,
        htm_len: usize,
        htu: *const c_char,
        htu_len: usize,
        nonce: *const c_char,
        nonce_len: usize,
        access_token: *const c_char,
        access_len: usize,
        jti: *const c_char,
        jti_len: usize,
        now: i64,
        lifetime: i64,
        out: *mut *mut c_char,
        out_len: *mut usize,
    ) -> c_int;
    pub(crate) fn cb2_holder_normalize_target(uri: *const c_char, len: usize, out: *mut *mut c_char) -> c_int;

    pub(crate) fn cb2_wrap(wrapping: *const LocalKey, key: *const LocalKey, out: *mut *mut c_char) -> c_int;
    pub(crate) fn cb2_unwrap(
        text: *const c_char,
        len: usize,
        wrapping: *const LocalKey,
        out: *mut *mut LocalKey,
    ) -> c_int;
    pub(crate) fn cb2_seal(to: *const RecipientPublicKey, key: *const LocalKey, out: *mut *mut c_char) -> c_int;
    pub(crate) fn cb2_unseal(
        text: *const c_char,
        len: usize,
        by: *const RecipientKey,
        out: *mut *mut LocalKey,
    ) -> c_int;
}
