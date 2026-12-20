use std::collections::{HashMap, HashSet};
use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use cb2::Claims;
use jsonwebtoken::{Algorithm, crypto};
use serde_json::Value;

use crate::Error;
use crate::clock::{self, Clock};
use crate::jwt_issuer::{Issuer, JwtIssuer, Kind, type_name};

const MAX_LENGTH: usize = 16_384;

/// What the caller knows about a JWT.
#[derive(Clone, Copy, Debug, Default)]
pub struct JwtChecks<'a> {
    /// The caller checked the proof of a token tied to a client.
    pub proof_checked: bool,
    /// The nonce sent with the login an ID token is from.
    pub nonce: Option<&'a str>,
    /// The kind of token it has to be, when the caller knows.
    pub kind: Option<Kind>,
}

/// What a JWT that passed every check says.
#[derive(Clone, Debug)]
pub struct VerifiedJwt {
    /// Its claims.
    pub claims: Claims,
    /// The provider it is from.
    pub issuer: String,
    /// The user, as [`JwtIssuer::subject`] names them.
    pub subject: String,
    /// The client it was given to.
    pub client_id: String,
    /// What it allows.
    pub scope: Vec<String>,
}

/// Checks the tokens of the providers you name, in the order docs/OAUTH.md
/// gives.
pub struct JwtVerifier {
    issuers: HashMap<String, Issuer>,
    clock_skew: u32,
    clock: Clock,
}

impl fmt::Debug for JwtVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JwtVerifier").field("issuers", &self.issuers.keys()).finish_non_exhaustive()
    }
}

/// Header and claims, read before the signature is checked only to find out whose key to use.
fn unverified(token: &str) -> Option<(Claims, Claims)> {
    let mut parts = token.split('.');
    let (header, claims, _signature) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() {
        return None;
    }
    let read = |part: &str| serde_json::from_slice::<Claims>(&URL_SAFE_NO_PAD.decode(part).ok()?).ok();
    Some((read(header)?, read(claims)?)).filter(|(header, _)| !header.contains_key("crit"))
}

/// A time claim, or `None` when it is no number.
fn time(claims: &Claims, name: &str) -> Option<f64> {
    claims.get(name).and_then(Value::as_f64)
}

impl JwtVerifier {
    /// A verifier for the tokens of these providers.
    ///
    /// # Errors
    /// [`Error::Mistake`] when one of them is unsafe or incomplete.
    pub fn new(issuers: impl IntoIterator<Item = JwtIssuer>) -> Result<Self, Error> {
        let mut named = HashMap::new();
        for given in issuers {
            let issuer = Issuer::new(given)?;
            if let Some(twice) = named.insert(issuer.given.issuer.clone(), issuer) {
                return Err(Error::mistake(format!("{} is named twice", twice.given.issuer)));
            }
        }
        if named.is_empty() {
            return Err(Error::mistake("name an issuer"));
        }
        let prefixes: HashSet<_> = named.values().filter_map(|issuer| issuer.given.name.as_ref()).collect();
        let nameless = |issuer: &&Issuer| issuer.given.name.is_none();
        let without = named.values().filter(nameless).count();
        let unsure = named.values().any(|issuer| nameless(&issuer) && issuer.given.subject.is_none());
        if prefixes.len() + without != named.len() || (named.len() > 1 && unsure) {
            return Err(Error::mistake(
                "with more than one issuer each needs a name of its own or subject, so that no user of one is taken for a user of another",
            ));
        }
        Ok(Self { issuers: named, clock_skew: 0, clock: clock::system() })
    }

    /// Allows clocks to differ by this many seconds.
    #[must_use]
    pub const fn clock_skew(mut self, seconds: u32) -> Self {
        self.clock_skew = seconds;
        self
    }

    /// Takes the time in Unix seconds from here, for tests.
    #[must_use]
    pub fn clock(mut self, clock: impl Fn() -> i64 + Send + Sync + 'static) -> Self {
        self.clock = std::sync::Arc::new(clock);
        self
    }

    /// What the JWT says.
    ///
    /// # Errors
    /// Why it was refused.
    pub async fn verify(&self, token: &str, checks: JwtChecks<'_>) -> Result<VerifiedJwt, Error> {
        if token.len() > MAX_LENGTH {
            return Err(Error::token("too_large"));
        }
        let (header, claims) = unverified(token).ok_or(Error::token("malformed"))?;
        let name = claims.get("iss").and_then(Value::as_str);
        let issuer = name.and_then(|name| self.issuers.get(name)).ok_or(Error::token("unknown_issuer"))?;
        signed(token, &header, issuer, checks.kind).await?;
        self.times(&claims)?;
        let audience = issuer.given.audience.as_str();
        let meant = match claims.get("aud") {
            Some(Value::Array(all)) => all.iter().any(|one| one == audience),
            Some(one) => one == audience,
            None => false,
        };
        if !meant {
            return Err(Error::token("audience"));
        }
        let client_id = issuer.client(&claims, checks.proof_checked, checks.nonce)?;
        let own = claims.get("sub").and_then(Value::as_str).unwrap_or_default();
        let subject = match (&issuer.given.subject, &issuer.given.name) {
            (Some(of), _) => of(&claims),
            (None, Some(name)) => format!("{name}|{own}"),
            (None, None) => own.to_owned(),
        };
        let scope = issuer.scope(&claims);
        Ok(VerifiedJwt { issuer: issuer.given.issuer.clone(), subject, client_id, scope, claims })
    }

    #[allow(clippy::cast_precision_loss)]
    fn times(&self, claims: &Claims) -> Result<(), Error> {
        let (at, skew) = ((self.clock)() as f64, f64::from(self.clock_skew));
        if time(claims, "exp").is_none_or(|exp| exp + skew <= at) {
            return Err(Error::token("expired"));
        }
        if claims.contains_key("nbf") && time(claims, "nbf").is_none_or(|nbf| nbf - skew > at) {
            return Err(Error::token("not_yet_valid"));
        }
        Ok(())
    }
}

async fn signed(token: &str, header: &Claims, issuer: &Issuer, kind: Option<Kind>) -> Result<(), Error> {
    let text = |name: &str| header.get(name).and_then(Value::as_str);
    let algorithm = text("alg").and_then(|name| name.parse::<Algorithm>().ok());
    let allowed = algorithm.filter(|algorithm| issuer.given.algorithms.contains(algorithm));
    let algorithm = allowed.ok_or(Error::token("algorithm"))?;
    let typed = text("typ").is_some_and(|name| type_name(name) == issuer.token_type);
    if !typed || kind.is_some_and(|kind| kind != issuer.given.accepts) {
        return Err(Error::token("type"));
    }
    let refused = Error::token("signature");
    let id = text("kid").ok_or_else(|| refused.clone())?;
    let key = issuer.find(id).await?.filter(|key| key.takes(algorithm)).ok_or_else(|| refused.clone())?;
    let (message, signature) = token.rsplit_once('.').ok_or_else(|| refused.clone())?;
    match crypto::verify(signature, message.as_bytes(), &key.key, algorithm) {
        Ok(true) => Ok(()),
        _ => Err(refused),
    }
}
