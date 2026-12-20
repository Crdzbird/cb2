//! The way claims take in and out of the engine, as JSON.

use std::ffi::{c_char, c_int};

use serde::Serialize;
use serde::de::DeserializeOwned;
use zeroize::Zeroizing;

use crate::{Error, result};

/// Claims as JSON members, for callers without a type of their own.
pub type Claims = serde_json::Map<String, serde_json::Value>;

/// Writes the claims and gives them to a call that makes a token.
pub(crate) fn make(
    claims: &impl Serialize,
    call: impl FnOnce(*const c_char, usize, *mut *mut c_char) -> c_int,
) -> Result<String, Error> {
    let json = Zeroizing::new(serde_json::to_vec(claims).map_err(|_| Error::Argument)?);
    result::text(|out| call(json.as_ptr().cast(), json.len(), out))
}

/// Reads the claims a call that opens a token gives.
pub(crate) fn read<T: DeserializeOwned>(call: impl FnOnce(*mut *mut c_char, *mut usize) -> c_int) -> Result<T, Error> {
    let json = result::bytes(call)?;
    serde_json::from_slice(&json).map_err(|_| Error::ClaimsMalformed)
}
