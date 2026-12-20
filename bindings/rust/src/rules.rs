use std::any::Any;
use std::ffi::{c_char, c_int, c_void};
use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};

use serde::Serialize;

use crate::{Error, ffi};

type Check<'a> = Box<dyn Fn(&str) -> bool + Send + Sync + 'a>;

/// The request a holder proof is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Request<'a> {
    /// The method, such as `GET`.
    #[serde(rename = "htm")]
    pub method: &'a str,
    /// The address, such as `https://api.example/v1/me`.
    #[serde(rename = "htu")]
    pub target: &'a str,
    /// The nonce the service gave out, if it did.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce: Option<&'a str>,
}

impl<'a> Request<'a> {
    /// A request without a nonce.
    #[must_use]
    pub const fn new(method: &'a str, target: &'a str) -> Self {
        Self { method, target, nonce: None }
    }
}

/// What a service expects of a token.
///
/// An issuer and an audience are required, or the rules have to say that any
/// will do. An end is required too, unless they say otherwise.
#[allow(clippy::struct_excessive_bools)]
#[derive(Default, Serialize)]
#[must_use]
pub struct Rules<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    issuer: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    audience: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    subject: Option<&'a str>,
    allow_any_issuer: bool,
    allow_any_audience: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    now: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    clock_skew: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    require_exp: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_lifetime: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_token_bytes: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    seen_jti: Option<&'a [&'a str]>,
    require_cnf: bool,
    ignore_cnf: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    proof: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    request: Option<Request<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    proof_lifetime: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    proof_seen_jti: Option<&'a [&'a str]>,
    #[serde(serialize_with = "is_there", skip_serializing_if = "Option::is_none")]
    replay: Option<Check<'a>>,
    #[serde(skip)]
    proof_replay: Option<Check<'a>>,
}

/// The engine is told only that there is a check; it gets the function beside the JSON.
#[allow(clippy::ref_option)]
fn is_there<S: serde::Serializer>(check: &Option<Check<'_>>, to: S) -> Result<S::Ok, S::Error> {
    to.serialize_bool(check.is_some())
}

impl<'a> Rules<'a> {
    /// Rules that expect this issuer and this audience.
    pub fn new(issuer: &'a str, audience: &'a str) -> Self {
        Self { issuer: Some(issuer), audience: Some(audience), ..Self::default() }
    }

    /// Expects this issuer.
    pub fn issuer(mut self, issuer: &'a str) -> Self {
        (self.issuer, self.allow_any_issuer) = (Some(issuer), false);
        self
    }

    /// Expects this audience.
    pub fn audience(mut self, audience: &'a str) -> Self {
        (self.audience, self.allow_any_audience) = (Some(audience), false);
        self
    }

    /// Accepts any issuer.
    pub fn any_issuer(mut self) -> Self {
        (self.issuer, self.allow_any_issuer) = (None, true);
        self
    }

    /// Accepts any audience.
    pub fn any_audience(mut self) -> Self {
        (self.audience, self.allow_any_audience) = (None, true);
        self
    }

    /// Expects this subject.
    pub fn subject(mut self, subject: &'a str) -> Self {
        self.subject = Some(subject);
        self
    }

    /// Checks the times against this one, in Unix seconds, in place of the clock.
    pub fn now(mut self, unix_seconds: i64) -> Self {
        self.now = Some(unix_seconds);
        self
    }

    /// Allows clocks to differ by this many seconds.
    pub fn clock_skew(mut self, seconds: u32) -> Self {
        self.clock_skew = Some(seconds);
        self
    }

    /// Accepts a token without an end.
    pub fn optional_exp(mut self) -> Self {
        self.require_exp = Some(false);
        self
    }

    /// Refuses a token that ends more than this many seconds from now.
    pub fn max_lifetime(mut self, seconds: u64) -> Self {
        self.max_lifetime = Some(seconds);
        self
    }

    /// Refuses a token longer than this unread; 16,384 unless set.
    pub fn max_token_bytes(mut self, bytes: u32) -> Self {
        self.max_token_bytes = Some(bytes);
        self
    }

    /// Asks about the id of each token that passed every other rule. The
    /// check gives true for an id it sees the first time, and remembers it. A
    /// check that panics refuses the token, and the panic goes on after the call.
    pub fn replay(mut self, check: impl Fn(&str) -> bool + Send + Sync + 'a) -> Self {
        self.replay = Some(Box::new(check));
        self
    }

    /// Refuses these ids, for tests and simple stores.
    pub fn seen_jti(mut self, ids: &'a [&'a str]) -> Self {
        self.seen_jti = Some(ids);
        self
    }

    /// Refuses a token that is not tied to a client.
    pub fn require_cnf(mut self) -> Self {
        self.require_cnf = true;
        self
    }

    /// Accepts a token tied to a client without its proof.
    pub fn ignore_cnf(mut self) -> Self {
        self.ignore_cnf = true;
        self
    }

    /// Checks the proof that came with the token for this request. A proof
    /// needs [`Self::proof_replay`] or [`Self::proof_seen_jti`] too.
    pub fn proof(mut self, proof: &'a str, request: Request<'a>) -> Self {
        (self.proof, self.request) = (Some(proof), Some(request));
        self
    }

    /// The longest a proof may live, in seconds; 60 unless set.
    pub fn proof_lifetime(mut self, seconds: u32) -> Self {
        self.proof_lifetime = Some(seconds);
        self
    }

    /// Asks about the id of each proof, like [`Self::replay`].
    pub fn proof_replay(mut self, check: impl Fn(&str) -> bool + Send + Sync + 'a) -> Self {
        self.proof_replay = Some(Box::new(check));
        self
    }

    /// Refuses these proof ids, for tests and simple stores.
    pub fn proof_seen_jti(mut self, ids: &'a [&'a str]) -> Self {
        self.proof_seen_jti = Some(ids);
        self
    }

    /// Runs a call of the engine with these rules as JSON and their checks.
    pub(crate) fn run<T>(&self, call: impl FnOnce(&Given<'_>) -> Result<T, Error>) -> Result<T, Error> {
        let mut active = Active { rules: self, panic: None };
        let given = Given {
            json: &serde_json::to_string(self).map_err(|_| Error::Argument)?,
            replay: self.replay.is_some().then_some(replay as ffi::ReplayFn),
            proof_replay: self.proof_replay.is_some().then_some(proof_replay as ffi::ReplayFn),
            user: (&raw mut active).cast(),
        };
        let result = call(&given);
        if let Some(panic) = active.panic {
            resume_unwind(panic);
        }
        result
    }
}

impl fmt::Debug for Rules<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Rules")
            .field("issuer", &self.issuer)
            .field("audience", &self.audience)
            .field("subject", &self.subject)
            .finish_non_exhaustive()
    }
}

/// What the engine is given beside the key and the token.
pub(crate) struct Given<'a> {
    pub(crate) json: &'a str,
    pub(crate) replay: Option<ffi::ReplayFn>,
    pub(crate) proof_replay: Option<ffi::ReplayFn>,
    pub(crate) user: *mut c_void,
}

struct Active<'r, 'a> {
    rules: &'r Rules<'a>,
    panic: Option<Box<dyn Any + Send>>,
}

unsafe extern "C" fn replay(user: *mut c_void, jti: *const c_char, len: usize) -> c_int {
    unsafe { ask(user, jti, len, |rules| rules.replay.as_ref()) }
}

unsafe extern "C" fn proof_replay(user: *mut c_void, jti: *const c_char, len: usize) -> c_int {
    unsafe { ask(user, jti, len, |rules| rules.proof_replay.as_ref()) }
}

/// # Safety
/// `user` is the `Active` of the running call and `jti` has `len` bytes.
unsafe fn ask<'a>(
    user: *mut c_void,
    jti: *const c_char,
    len: usize,
    check: impl for<'r> FnOnce(&'r Rules<'a>) -> Option<&'r Check<'a>>,
) -> c_int {
    let active = unsafe { &mut *user.cast::<Active<'_, 'a>>() };
    let id = unsafe { std::slice::from_raw_parts(jti.cast::<u8>(), len) };
    let (Ok(id), Some(check)) = (std::str::from_utf8(id), check(active.rules)) else {
        return 0;
    };
    match catch_unwind(AssertUnwindSafe(|| check(id))) {
        Ok(accepted) => c_int::from(accepted),
        Err(panic) => {
            active.panic = Some(panic);
            0
        }
    }
}
