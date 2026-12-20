//! Holder proofs: a client shows with each request that it holds the key its
//! token is tied to, so that a stolen token is useless.
//!
//! The issuer puts a key into the claim `cnf`: the text of a new [`LocalKey`],
//! which it also gives to the client, or the public key of the client. The
//! service checks token and proof together through [`Rules::proof`](crate::Rules::proof).

use std::ptr;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::{Error, LocalKey, Request, SecretKey, ffi, result};

/// What a proof is for.
#[derive(Clone, Copy, Debug)]
#[must_use]
pub struct Proof<'a> {
    request: Request<'a>,
    access_token: &'a str,
    id: &'a str,
    now: Option<i64>,
    lifetime: i64,
}

impl<'a> Proof<'a> {
    /// A proof for one request with one access token. The id has to be new
    /// each time, such as a random UUID. It lives 60 seconds.
    pub const fn new(request: Request<'a>, access_token: &'a str, id: &'a str) -> Self {
        Self { request, access_token, id, now: None, lifetime: 60 }
    }

    /// Sets the time it is made, in Unix seconds, in place of the clock.
    pub const fn at(mut self, unix_seconds: i64) -> Self {
        self.now = Some(unix_seconds);
        self
    }

    /// Sets how many seconds it lives.
    pub const fn lifetime(mut self, seconds: u32) -> Self {
        self.lifetime = seconds as i64;
        self
    }

    /// Makes the proof with the key the issuer gave out with the token.
    ///
    /// # Errors
    /// [`Error::Argument`] when the request or the id is not acceptable.
    pub fn with_local_key(&self, proof_key: &LocalKey) -> Result<String, Error> {
        let (nonce, nonce_len) = self.nonce();
        result::text(|out| unsafe {
            ffi::cb2_holder_prove_local(
                proof_key.as_ptr(),
                self.request.method.as_ptr().cast(),
                self.request.method.len(),
                self.request.target.as_ptr().cast(),
                self.request.target.len(),
                nonce.cast(),
                nonce_len,
                self.access_token.as_ptr().cast(),
                self.access_token.len(),
                self.id.as_ptr().cast(),
                self.id.len(),
                self.made_at(),
                self.lifetime,
                out,
                ptr::null_mut(),
            )
        })
    }

    /// Makes the proof with the key pair of the client.
    ///
    /// # Errors
    /// [`Error::Argument`] when the request or the id is not acceptable.
    pub fn with_secret_key(&self, client: &SecretKey) -> Result<String, Error> {
        let (nonce, nonce_len) = self.nonce();
        result::text(|out| unsafe {
            ffi::cb2_holder_prove(
                client.as_ptr(),
                self.request.method.as_ptr().cast(),
                self.request.method.len(),
                self.request.target.as_ptr().cast(),
                self.request.target.len(),
                nonce.cast(),
                nonce_len,
                self.access_token.as_ptr().cast(),
                self.access_token.len(),
                self.id.as_ptr().cast(),
                self.id.len(),
                self.made_at(),
                self.lifetime,
                out,
                ptr::null_mut(),
            )
        })
    }

    fn nonce(&self) -> (*const u8, usize) {
        self.request.nonce.map_or((ptr::null(), 0), |nonce| (nonce.as_ptr(), nonce.len()))
    }

    fn made_at(&self) -> i64 {
        self.now.unwrap_or_else(|| {
            let since = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        })
    }
}

/// The form of an address a proof is bound to, for a look at it.
///
/// # Errors
/// [`Error::Argument`] when this is no address.
pub fn normalize_target(uri: &str) -> Result<String, Error> {
    result::text(|out| unsafe { ffi::cb2_holder_normalize_target(uri.as_ptr().cast(), uri.len(), out) })
}
