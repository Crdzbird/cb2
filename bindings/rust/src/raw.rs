//! The formats themselves, with any bytes as the message and no claims. The
//! caller checks what the message says.

use zeroize::Zeroizing;

use crate::{Error, LocalKey, PublicKey, SecretKey, ffi, result};

/// Encrypts a message as a `cb2.local` token. The footer is sent in the clear.
///
/// # Errors
/// [`Error::Internal`] when the engine fails.
pub fn seal(key: &LocalKey, message: &[u8], footer: &[u8], implicit: &[u8]) -> Result<String, Error> {
    let mut len = 0;
    result::text(|out| unsafe {
        ffi::cb2_local_seal(
            key.as_ptr(),
            message.as_ptr(),
            message.len(),
            footer.as_ptr(),
            footer.len(),
            implicit.as_ptr(),
            implicit.len(),
            out,
            &raw mut len,
        )
    })
}

/// Signs a message as a `cb2.public` token. The message can be read by anyone.
///
/// # Errors
/// [`Error::Internal`] when the engine fails.
pub fn sign(key: &SecretKey, message: &[u8], footer: &[u8], implicit: &[u8]) -> Result<String, Error> {
    let mut len = 0;
    result::text(|out| unsafe {
        ffi::cb2_public_sign(
            key.as_ptr(),
            message.as_ptr(),
            message.len(),
            footer.as_ptr(),
            footer.len(),
            implicit.as_ptr(),
            implicit.len(),
            out,
            &raw mut len,
        )
    })
}

/// Opens a `cb2.local` token and gives its message, which is wiped when
/// dropped. A token longer than `max_token_bytes` is refused; `None` means 16,384.
///
/// # Errors
/// [`Error::Invalid`], or [`Error::TooLarge`].
pub fn open(
    token: &str,
    key: &LocalKey,
    footer: &[u8],
    implicit: &[u8],
    max_token_bytes: Option<usize>,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    result::bytes(|out, len| unsafe {
        ffi::cb2_local_open(
            key.as_ptr(),
            token.as_ptr().cast(),
            token.len(),
            footer.as_ptr(),
            footer.len(),
            implicit.as_ptr(),
            implicit.len(),
            max_token_bytes.unwrap_or(0),
            out,
            len,
        )
    })
}

/// Checks a `cb2.public` token and gives its message. A token longer than
/// `max_token_bytes` is refused; `None` means 16,384.
///
/// # Errors
/// [`Error::Invalid`], or [`Error::TooLarge`].
pub fn verify(
    token: &str,
    key: &PublicKey,
    footer: &[u8],
    implicit: &[u8],
    max_token_bytes: Option<usize>,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    result::bytes(|out, len| unsafe {
        ffi::cb2_public_verify(
            key.as_ptr(),
            token.as_ptr().cast(),
            token.len(),
            footer.as_ptr(),
            footer.len(),
            implicit.as_ptr(),
            implicit.len(),
            max_token_bytes.unwrap_or(0),
            out,
            len,
        )
    })
}
