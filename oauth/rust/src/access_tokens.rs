use std::fmt;

use cb2::{Claims, Rules, token};
use serde_json::Value;
use uuid::Uuid;

use crate::clock::{self, Clock};
use crate::keys::Keys;
use crate::{Code, Error, scope};

pub(crate) const OWN: [&str; 10] = ["iss", "sub", "aud", "exp", "nbf", "iat", "jti", "cnf", "client_id", "scope"];
const LIFETIME: u32 = 900;

/// A new token, its lifetime in seconds and its scope.
#[derive(Clone, PartialEq, Eq)]
pub struct Issued {
    /// The token.
    pub token: String,
    /// Its lifetime in seconds.
    pub expires_in: i64,
    /// Its scope, empty when it has none.
    pub scope: String,
}

/// The token is left out, so that it does not end in a log.
impl fmt::Debug for Issued {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Issued")
            .field("expires_in", &self.expires_in)
            .field("scope", &self.scope)
            .finish_non_exhaustive()
    }
}

/// What a new access token says.
#[derive(Clone, Debug, Default)]
pub struct Grant<'a> {
    /// The user.
    pub subject: &'a str,
    /// The client the token is given to.
    pub client_id: &'a str,
    /// The service the token is for.
    pub audience: &'a str,
    /// What it allows: names separated by a space.
    pub scope: Option<&'a str>,
    /// Its lifetime in seconds, when it is not the usual one.
    pub lifetime: Option<u32>,
    /// A time in Unix seconds it may not outlive.
    pub not_after: Option<i64>,
    /// The key of the client it is tied to.
    pub cnf: Option<&'a str>,
    /// Claims of your own.
    pub claims: Claims,
}

impl<'a> Grant<'a> {
    /// A token about this user, for this client and this service.
    #[must_use]
    pub fn new(subject: &'a str, client_id: &'a str, audience: &'a str) -> Self {
        Self { subject, client_id, audience, ..Self::default() }
    }

    /// With this scope.
    #[must_use]
    pub fn scope(mut self, scope: &'a str) -> Self {
        self.scope = Some(scope);
        self
    }
}

/// What a service expects of an access token.
#[derive(Debug, Default)]
pub struct Expect<'a> {
    audiences: Vec<&'a str>,
    scope: Option<&'a str>,
    rules: Rules<'a>,
}

impl<'a> Expect<'a> {
    /// A token for this service.
    #[must_use]
    pub fn audience(audience: &'a str) -> Self {
        Self::any_of([audience])
    }

    /// A token for one of these services.
    #[must_use]
    pub fn any_of(audiences: impl IntoIterator<Item = &'a str>) -> Self {
        Self { audiences: audiences.into_iter().collect(), ..Self::default() }
    }

    /// A token that allows all of this.
    #[must_use]
    pub fn scope(mut self, scope: &'a str) -> Self {
        self.scope = Some(scope);
        self
    }

    /// More rules, such as the proof of a token tied to a client. The issuer,
    /// the audience and the time in them are not used.
    #[must_use]
    pub fn rules(mut self, rules: Rules<'a>) -> Self {
        self.rules = rules;
        self
    }
}

impl<'a> From<&'a str> for Expect<'a> {
    fn from(audience: &'a str) -> Self {
        Self::audience(audience)
    }
}

/// Issues and checks OAuth access tokens in the cb2 format.
pub struct AccessTokens {
    issuer: String,
    keys: Keys,
    lifetime: u32,
    clock: Clock,
}

impl fmt::Debug for AccessTokens {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccessTokens").field("issuer", &self.issuer).finish_non_exhaustive()
    }
}

impl AccessTokens {
    /// Tokens of this issuer under these keys. They live 15 minutes unless
    /// [`Self::lifetime`] says otherwise.
    ///
    /// # Errors
    /// [`Error::Mistake`] without an issuer.
    pub fn new(issuer: &str, keys: Keys) -> Result<Self, Error> {
        if issuer.is_empty() {
            return Err(Error::mistake("an issuer is required"));
        }
        Ok(Self { issuer: issuer.to_owned(), keys, lifetime: LIFETIME, clock: clock::system() })
    }

    /// Sets how long new tokens live, in seconds.
    #[must_use]
    pub fn lifetime(mut self, seconds: u32) -> Self {
        self.lifetime = seconds;
        self
    }

    /// Takes the time in Unix seconds from here, for tests.
    #[must_use]
    pub fn clock(mut self, clock: impl Fn() -> i64 + Send + Sync + 'static) -> Self {
        self.clock = std::sync::Arc::new(clock);
        self
    }

    /// Makes an access token for one service.
    ///
    /// # Errors
    /// A refusal when it would have ended already, and [`Error::Mistake`]
    /// when the keys can only check or a claim of yours has a name this crate
    /// uses.
    pub fn issue(&self, grant: &Grant<'_>) -> Result<Issued, Error> {
        if let Some(name) = OWN.into_iter().find(|name| grant.claims.contains_key(*name)) {
            return Err(Error::mistake(format!("{name} is not a claim of your own")));
        }
        let at = (self.clock)();
        let end = at + i64::from(grant.lifetime.unwrap_or(self.lifetime));
        let end = grant.not_after.map_or(end, |latest| latest.min(end));
        if end <= at {
            return Err(Error::token("expired"));
        }
        let scope = scope::names(grant.scope.unwrap_or_default()).join(" ");
        let mut claims = grant.claims.clone();
        let mut put = |name: &str, value: String| claims.insert(name.to_owned(), Value::String(value));
        put("iss", self.issuer.clone());
        put("sub", grant.subject.to_owned());
        put("aud", grant.audience.to_owned());
        put("exp", clock::text(end)?);
        put("iat", clock::text(at)?);
        put("jti", Uuid::new_v4().to_string());
        put("client_id", grant.client_id.to_owned());
        if let Some(cnf) = grant.cnf {
            put("cnf", cnf.to_owned());
        }
        if !scope.is_empty() {
            put("scope", scope.clone());
        }
        Ok(Issued { token: self.keys.make(&claims)?, expires_in: end - at, scope })
    }

    /// Opens an access token made for a service and gives its claims.
    /// `expect` is the name of the service, or an [`Expect`] with more.
    ///
    /// # Errors
    /// Why it was refused.
    pub async fn verify(&self, token: &str, expect: impl Into<Expect<'_>>) -> Result<Claims, Error> {
        let Expect { audiences, scope, rules } = expect.into();
        let rules = rules.issuer(&self.issuer).now((self.clock)());
        let rules = match audiences.as_slice() {
            [] => return Err(Error::mistake("an audience is required")),
            [one] => rules.audience(one),
            _ => rules.any_audience(),
        };
        let id = token::peek_key_id(token)?.ok_or(Error::token("invalid"))?;
        let key = self.keys.find(&id).await?.ok_or(Error::token("invalid"))?;
        let claims = key.open(token, &rules)?;
        let text = |name: &str| claims.get(name).and_then(Value::as_str);
        if !text("aud").is_some_and(|audience| audiences.contains(&audience)) {
            return Err(Error::token("audience_mismatch"));
        }
        let has = scope::names(text("scope").unwrap_or_default());
        if scope::names(scope.unwrap_or_default()).iter().any(|name| !has.contains(name)) {
            return Err(Error::Refused { code: Code::InsufficientScope, reason: "scope" });
        }
        Ok(claims)
    }

    #[cfg(test)]
    pub(crate) const fn keys(&self) -> &Keys {
        &self.keys
    }
}
