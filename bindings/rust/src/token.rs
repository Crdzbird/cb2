//! Tokens that carry claims: `cb2.local` under a shared key and `cb2.public`
//! under a signing pair.
//!
//! Claims are anything serde can write as a JSON object: a type of yours,
//! [`Claims`](crate::Claims), or `json!`. `iss`, `sub`, `aud`, `exp`, `nbf`,
//! `iat`, `jti` and `cnf` have to be texts, the times in RFC 3339 form.
//!
//! The implicit assertion is something both sides know and that is not sent;
//! a token opens only under the one it was made with. Most callers give `b""`.

use std::ptr;

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::{Error, LocalKey, PublicKey, Rules, SecretKey, claims, ffi, result};

/// Makes a `cb2.local` token. Only holders of the key can read it.
///
/// # Errors
/// [`Error::Argument`] when the claims are not acceptable.
pub fn seal(key: &LocalKey, claims: &impl Serialize, implicit: &[u8]) -> Result<String, Error> {
    claims::make(claims, |json, len, out| unsafe {
        ffi::cb2_token_seal(key.as_ptr(), json, len, implicit.as_ptr(), implicit.len(), out, ptr::null_mut())
    })
}

/// Makes a `cb2.public` token. Anyone can read it, and the public half of the
/// key checks it.
///
/// # Errors
/// [`Error::Argument`] when the claims are not acceptable.
pub fn sign(key: &SecretKey, claims: &impl Serialize, implicit: &[u8]) -> Result<String, Error> {
    claims::make(claims, |json, len, out| unsafe {
        ffi::cb2_token_sign(key.as_ptr(), json, len, implicit.as_ptr(), implicit.len(), out, ptr::null_mut())
    })
}

/// Opens a `cb2.local` token under rules and gives its claims.
///
/// # Errors
/// Why it was refused. There is no way to get the claims of a refused token.
pub fn open<T: DeserializeOwned>(token: &str, key: &LocalKey, rules: &Rules<'_>, implicit: &[u8]) -> Result<T, Error> {
    rules.run(|given| {
        claims::read(|out, len| unsafe {
            ffi::cb2_token_open(
                key.as_ptr(),
                token.as_ptr().cast(),
                token.len(),
                given.json.as_ptr().cast(),
                given.json.len(),
                implicit.as_ptr(),
                implicit.len(),
                given.replay,
                given.proof_replay,
                given.user,
                out,
                len,
            )
        })
    })
}

/// Checks a `cb2.public` token under rules and gives its claims.
///
/// # Errors
/// Why it was refused. There is no way to get the claims of a refused token.
pub fn verify<T: DeserializeOwned>(
    token: &str,
    key: &PublicKey,
    rules: &Rules<'_>,
    implicit: &[u8],
) -> Result<T, Error> {
    rules.run(|given| {
        claims::read(|out, len| unsafe {
            ffi::cb2_token_verify(
                key.as_ptr(),
                token.as_ptr().cast(),
                token.len(),
                given.json.as_ptr().cast(),
                given.json.len(),
                implicit.as_ptr(),
                implicit.len(),
                given.replay,
                given.proof_replay,
                given.user,
                out,
                len,
            )
        })
    })
}

/// The id of the key a token names, or `None`. Nothing is checked yet: use it
/// to pick a key and for nothing else.
///
/// # Errors
/// [`Error::Internal`] when the engine is out of memory. Text that is no token names no key.
pub fn peek_key_id(token: &str) -> Result<Option<String>, Error> {
    result::optional_text(|out| unsafe { ffi::cb2_peek_key_id(token.as_ptr().cast(), token.len(), out) })
}
