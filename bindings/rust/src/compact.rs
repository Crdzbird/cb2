//! The experimental compact forms `cb3.local` and `cb3.public`: the same
//! keys, rules and refusals as [`token`](crate::token), in about half the
//! length for `cb3.local`. The format can still change, so store none.
//!
//! A [`ClaimTable`] both sides have makes them shorter still: an issuer or an
//! audience in it travels as a number.

use std::fmt;
use std::ptr::{self, NonNull};

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::key::handle;
use crate::{Error, LocalKey, PublicKey, Rules, SecretKey, claims, ffi, result};

/// A digest of a key id, which a compact token carries in its place.
pub type KeyDigest = [u8; 16];

handle! {
    /// An ordered list of 1 to 256 issuers and audiences that both sides have.
    ClaimTable, cb2_claim_table_free
}

impl ClaimTable {
    /// A table of these entries. The order is part of it.
    ///
    /// # Errors
    /// [`Error::Argument`] for no entries, more than 256, or two that are the same.
    pub fn new(entries: &[&str]) -> Result<Self, Error> {
        let json = serde_json::to_string(entries).map_err(|_| Error::Argument)?;
        Self::make(|out| unsafe { ffi::cb2_claim_table_from_json(json.as_ptr().cast(), json.len(), out) })
    }

    /// The digest of the table, to compare that both sides have the same.
    ///
    /// # Errors
    /// [`Error::Internal`] when the engine is out of memory.
    pub fn digest(&self) -> Result<[u8; 32], Error> {
        result::digest(|out| unsafe { ffi::cb2_claim_table_digest(self.as_ptr(), out) })?.ok_or(Error::Internal)
    }
}

fn pointer(table: Option<&ClaimTable>) -> *const ffi::ClaimTable {
    table.map_or(ptr::null(), ClaimTable::as_ptr)
}

/// Makes a `cb3.local` token.
///
/// # Errors
/// [`Error::Argument`] when the claims are not acceptable, which here includes
/// numbers that are no integers.
pub fn seal(
    key: &LocalKey,
    claims: &impl Serialize,
    implicit: &[u8],
    table: Option<&ClaimTable>,
) -> Result<String, Error> {
    claims::make(claims, |json, len, out| unsafe {
        ffi::cb2_compact_seal_with_table(
            key.as_ptr(),
            pointer(table),
            json,
            len,
            implicit.as_ptr(),
            implicit.len(),
            out,
            ptr::null_mut(),
        )
    })
}

/// Makes a `cb3.public` token.
///
/// # Errors
/// [`Error::Argument`] when the claims are not acceptable.
pub fn sign(
    key: &SecretKey,
    claims: &impl Serialize,
    implicit: &[u8],
    table: Option<&ClaimTable>,
) -> Result<String, Error> {
    claims::make(claims, |json, len, out| unsafe {
        ffi::cb2_compact_sign_with_table(
            key.as_ptr(),
            pointer(table),
            json,
            len,
            implicit.as_ptr(),
            implicit.len(),
            out,
            ptr::null_mut(),
        )
    })
}

/// Opens a `cb3.local` token made under the same table.
///
/// # Errors
/// Why it was refused.
pub fn open<T: DeserializeOwned>(
    token: &str,
    key: &LocalKey,
    rules: &Rules<'_>,
    implicit: &[u8],
    table: Option<&ClaimTable>,
) -> Result<T, Error> {
    rules.run(|given| {
        claims::read(|out, len| unsafe {
            ffi::cb2_compact_open_with_table(
                key.as_ptr(),
                pointer(table),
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

/// Checks a `cb3.public` token made under the same table.
///
/// # Errors
/// Why it was refused.
pub fn verify<T: DeserializeOwned>(
    token: &str,
    key: &PublicKey,
    rules: &Rules<'_>,
    implicit: &[u8],
    table: Option<&ClaimTable>,
) -> Result<T, Error> {
    rules.run(|given| {
        claims::read(|out, len| unsafe {
            ffi::cb2_compact_verify_with_table(
                key.as_ptr(),
                pointer(table),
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

/// The digest of the key id a token names, or `None`. Nothing is checked yet.
///
/// # Errors
/// [`Error::Internal`] when the engine is out of memory. Text that is no token names no key.
pub fn peek_key_digest(token: &str) -> Result<Option<KeyDigest>, Error> {
    result::digest(|out| unsafe { ffi::cb2_compact_peek_key_digest(token.as_ptr().cast(), token.len(), out) })
}

/// The digest of a key id, to find the key of a token.
///
/// # Errors
/// [`Error::Argument`] when this is no acceptable id.
pub fn key_digest(id: &str) -> Result<KeyDigest, Error> {
    result::digest(|out| unsafe { ffi::cb2_compact_key_digest(id.as_ptr().cast(), id.len(), out) })?
        .ok_or(Error::Internal)
}
