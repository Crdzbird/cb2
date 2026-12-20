use std::fmt;
use std::ptr::{self, NonNull};

use zeroize::Zeroizing;

use crate::result::{PLAIN, SECRET, take};
use crate::{Error, ffi};

/// A handle of the engine as a Rust value: freed when dropped, usable from
/// several threads at once, changed only through `&mut`.
macro_rules! handle {
    ($(#[$doc:meta])* $name:ident, $free:ident) => {
        $(#[$doc])*
        pub struct $name(NonNull<ffi::$name>);

        unsafe impl Send for $name {}
        unsafe impl Sync for $name {}

        impl Drop for $name {
            fn drop(&mut self) {
                unsafe { ffi::$free(self.0.as_ptr()) }
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($name)).finish_non_exhaustive()
            }
        }

        impl $name {
            pub(crate) fn make(call: impl FnOnce(*mut *mut ffi::$name) -> std::ffi::c_int) -> Result<Self, Error> {
                let mut out = ptr::null_mut();
                Error::check(call(&raw mut out))?;
                NonNull::new(out).map(Self).ok_or(Error::Internal)
            }

            pub(crate) fn as_ptr(&self) -> *const ffi::$name {
                self.0.as_ptr()
            }
        }
    };
}
pub(crate) use handle;

/// The texts a key is read from and written to.
macro_rules! texts {
    ($name:ident, $from_bytes:ident, $from_paserk:ident, $len:literal bytes, $text:literal) => {
        impl $name {
            #[doc = concat!("A key from its ", $len, " bytes.")]
            ///
            /// # Errors
            /// [`Error::Argument`] when they are no key.
            pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
                Self::make(|out| unsafe { ffi::$from_bytes(bytes.as_ptr(), bytes.len(), out) })
            }

            #[doc = concat!("A key from its `", $text, "` text.")]
            ///
            /// # Errors
            /// [`Error::Argument`] when the text is no such key.
            pub fn from_paserk(text: &str) -> Result<Self, Error> {
                Self::make(|out| unsafe { ffi::$from_paserk(text.as_ptr().cast(), text.len(), out) })
            }
        }

        impl std::str::FromStr for $name {
            type Err = Error;

            fn from_str(text: &str) -> Result<Self, Error> {
                Self::from_paserk(text)
            }
        }
    };
}

macro_rules! generated {
    ($name:ident, $generate:ident) => {
        impl $name {
            /// A new random key.
            ///
            /// # Errors
            /// [`Error::Internal`] when the engine cannot make one.
            pub fn generate() -> Result<Self, Error> {
                Self::make(|out| unsafe { ffi::$generate(out) })
            }
        }
    };
}

macro_rules! secret_text {
    ($name:ident, $to_paserk:ident, $text:literal) => {
        impl $name {
            #[doc = concat!("The `", $text, "` text of this key. It is the key: keep it in a secret store. It is wiped when dropped.")]
            #[must_use]
            pub fn to_paserk(&self) -> Zeroizing<String> {
                let text = unsafe { take(ffi::$to_paserk(self.as_ptr()), SECRET) };
                Zeroizing::new(text.expect("the engine is out of memory"))
            }
        }
    };
}

macro_rules! public_text {
    ($name:ident, $to_paserk:ident, $text:literal) => {
        impl $name {
            #[doc = concat!("The `", $text, "` text of this key, which may be published.")]
            #[must_use]
            pub fn to_paserk(&self) -> String {
                unsafe { take(ffi::$to_paserk(self.as_ptr()), PLAIN) }.expect("the engine is out of memory")
            }
        }

        impl PartialEq for $name {
            fn eq(&self, other: &Self) -> bool {
                self.to_paserk() == other.to_paserk()
            }
        }

        impl Eq for $name {}
    };
}

macro_rules! paserk_id {
    ($name:ident, $paserk_id:ident, $text:literal) => {
        impl $name {
            #[doc = concat!("The `", $text, "` id of this key, a digest that names it and may be public.")]
            #[must_use]
            pub fn paserk_id(&self) -> String {
                unsafe { take(ffi::$paserk_id(self.as_ptr()), PLAIN) }.expect("the engine is out of memory")
            }
        }
    };
}

macro_rules! key_id {
    ($name:ident, $key_id:ident, $set:ident, $clear:ident) => {
        impl $name {
            /// The id tokens name this key by: a digest of the key unless one
            /// was set, and `None` when it was cleared.
            #[must_use]
            pub fn key_id(&self) -> Option<String> {
                unsafe { take(ffi::$key_id(self.as_ptr()), PLAIN) }
            }

            /// Sets the id. Keep it under 1,000 bytes.
            ///
            /// # Errors
            /// [`Error::Argument`] for an id with invisible or reversed characters.
            pub fn set_key_id(&mut self, id: &str) -> Result<(), Error> {
                Error::check(unsafe { ffi::$set(self.0.as_ptr(), id.as_ptr().cast(), id.len()) })
            }

            /// Leaves the id out of new tokens, and refuses tokens that have one.
            pub fn clear_key_id(&mut self) {
                unsafe { ffi::$clear(self.0.as_ptr()) }
            }

            /// This key under another id.
            ///
            /// # Errors
            /// [`Error::Argument`] for an id with invisible or reversed characters.
            pub fn with_key_id(mut self, id: &str) -> Result<Self, Error> {
                self.set_key_id(id)?;
                Ok(self)
            }
        }
    };
}

handle! {
    /// A shared key: makes and opens `cb2.local` tokens, and wraps other keys.
    /// Whoever has it can make tokens for anyone. It is wiped when dropped.
    LocalKey, cb2_local_key_free
}
generated!(LocalKey, cb2_local_key_generate);
texts!(LocalKey, cb2_local_key_from_bytes, cb2_local_key_from_paserk, 32 bytes, "kcb2.local.");
secret_text!(LocalKey, cb2_local_key_to_paserk, "kcb2.local.");
paserk_id!(LocalKey, cb2_local_key_paserk_id, "kcb2.lid.");
key_id!(LocalKey, cb2_local_key_key_id, cb2_local_key_set_key_id, cb2_local_key_clear_key_id);

handle! {
    /// The secret half of a signing pair, Ed25519 and ML-DSA-65: makes
    /// `cb2.public` tokens. It is wiped when dropped.
    SecretKey, cb2_secret_key_free
}
generated!(SecretKey, cb2_secret_key_generate);
texts!(SecretKey, cb2_secret_key_from_bytes, cb2_secret_key_from_paserk, 6048 bytes, "kcb2.secret.");
secret_text!(SecretKey, cb2_secret_key_to_paserk, "kcb2.secret.");
key_id!(SecretKey, cb2_secret_key_key_id, cb2_secret_key_set_key_id, cb2_secret_key_clear_key_id);

impl SecretKey {
    /// The public half, which checks what this key signs. It has the digest
    /// of the key as its id, or the id set here.
    ///
    /// # Errors
    /// [`Error::Internal`] when the engine is out of memory.
    pub fn public_key(&self) -> Result<PublicKey, Error> {
        PublicKey::make(|out| unsafe { ffi::cb2_secret_key_public_key(self.as_ptr(), out) })
    }
}

handle! {
    /// The public half of a signing pair: checks `cb2.public` tokens.
    PublicKey, cb2_public_key_free
}
texts!(PublicKey, cb2_public_key_from_bytes, cb2_public_key_from_paserk, 1984 bytes, "kcb2.public.");
public_text!(PublicKey, cb2_public_key_to_paserk, "kcb2.public.");
paserk_id!(PublicKey, cb2_public_key_paserk_id, "kcb2.pid.");
key_id!(PublicKey, cb2_public_key_key_id, cb2_public_key_set_key_id, cb2_public_key_clear_key_id);

handle! {
    /// The secret half of a recipient pair, X-Wing: opens keys that were
    /// sealed to its public half. It is wiped when dropped.
    RecipientKey, cb2_recipient_key_free
}
generated!(RecipientKey, cb2_recipient_key_generate);
texts!(
    RecipientKey,
    cb2_recipient_key_from_bytes,
    cb2_recipient_key_from_paserk,
    32 bytes,
    "kcb2.recipient-secret."
);
secret_text!(RecipientKey, cb2_recipient_key_to_paserk, "kcb2.recipient-secret.");
paserk_id!(RecipientKey, cb2_recipient_key_paserk_id, "kcb2.rid.");

impl RecipientKey {
    /// The public half, which others seal keys to.
    ///
    /// # Errors
    /// [`Error::Internal`] when the engine is out of memory.
    pub fn public_key(&self) -> Result<RecipientPublicKey, Error> {
        RecipientPublicKey::make(|out| unsafe { ffi::cb2_recipient_key_public_key(self.as_ptr(), out) })
    }
}

handle! {
    /// The public half of a recipient pair: seals keys to it.
    RecipientPublicKey, cb2_recipient_public_key_free
}
texts!(
    RecipientPublicKey,
    cb2_recipient_public_key_from_bytes,
    cb2_recipient_public_key_from_paserk,
    1216 bytes,
    "kcb2.recipient."
);
public_text!(RecipientPublicKey, cb2_recipient_public_key_to_paserk, "kcb2.recipient.");
paserk_id!(RecipientPublicKey, cb2_recipient_public_key_paserk_id, "kcb2.rid.");
