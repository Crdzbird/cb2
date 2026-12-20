//! Keys on their way: wrapped under another key, or sealed to a recipient.

use crate::{Error, LocalKey, RecipientKey, RecipientPublicKey, ffi, result};

/// Encrypts a key under another one, as `kcb2.local-wrap.` text.
///
/// # Errors
/// [`Error::Internal`] when the engine fails.
pub fn wrap(wrapping: &LocalKey, key: &LocalKey) -> Result<String, Error> {
    result::text(|out| unsafe { ffi::cb2_wrap(wrapping.as_ptr(), key.as_ptr(), out) })
}

/// Opens a wrapped key.
///
/// # Errors
/// [`Error::Invalid`] for another wrapping key or a changed text.
pub fn unwrap(text: &str, wrapping: &LocalKey) -> Result<LocalKey, Error> {
    LocalKey::make(|out| unsafe { ffi::cb2_unwrap(text.as_ptr().cast(), text.len(), wrapping.as_ptr(), out) })
}

/// Encrypts a key to a recipient, as `kcb2.seal.` text. A quantum computer
/// does not help to open it.
///
/// # Errors
/// [`Error::Internal`] when the engine fails.
pub fn seal(to: &RecipientPublicKey, key: &LocalKey) -> Result<String, Error> {
    result::text(|out| unsafe { ffi::cb2_seal(to.as_ptr(), key.as_ptr(), out) })
}

/// Opens a sealed key.
///
/// # Errors
/// [`Error::Invalid`] for another recipient or a changed text.
pub fn unseal(text: &str, by: &RecipientKey) -> Result<LocalKey, Error> {
    LocalKey::make(|out| unsafe { ffi::cb2_unseal(text.as_ptr().cast(), text.len(), by.as_ptr(), out) })
}
