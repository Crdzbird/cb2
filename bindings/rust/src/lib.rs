//! cb2 tokens: the job of JWT with the claim checks built in, and signatures
//! made to resist quantum computers.
//!
//! ```
//! use cb2::{Claims, LocalKey, Rules, token};
//! use serde_json::json;
//!
//! let key = LocalKey::generate()?;
//! let token = token::seal(&key, &json!({
//!     "iss": "https://issuer.example",
//!     "aud": "api",
//!     "sub": "user-1",
//!     "exp": "2099-01-01T00:00:00Z",
//!     "role": "admin",
//! }), b"")?;
//!
//! let claims: Claims = token::open(&token, &key, &Rules::new("https://issuer.example", "api"), b"")?;
//! assert_eq!(claims["role"], "admin");
//!
//! let refused = token::open::<Claims>(&token, &key, &Rules::new("https://issuer.example", "billing"), b"");
//! assert_eq!(refused.unwrap_err().name(), "audience_mismatch");
//! # Ok::<(), cb2::Error>(())
//! ```
//!
//! [`token`] is what most programs need. [`holder`] ties a token to its
//! client, [`key_transport`] hands keys over, [`compact`] has the shorter
//! experimental forms, and [`raw`] the formats without claims.
//!
//! The crate has the engine inside, a C library with libsodium, BLAKE3 and
//! liboqs, for macOS, Linux with glibc, and Windows. cb2 has not been reviewed
//! by anyone but its author.

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
mod readme {}

mod claims;
pub mod compact;
mod error;
mod ffi;
pub mod holder;
mod key;
pub mod key_transport;
pub mod raw;
mod result;
mod rules;
pub mod token;

pub use claims::Claims;
pub use error::Error;
pub use key::{LocalKey, PublicKey, RecipientKey, RecipientPublicKey, SecretKey};
pub use rules::{Request, Rules};

/// The version of the engine.
#[must_use]
pub fn version() -> &'static str {
    let text = unsafe { std::ffi::CStr::from_ptr(ffi::cb2_version()) };
    text.to_str().unwrap_or("unknown")
}
