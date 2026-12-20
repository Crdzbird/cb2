use std::sync::Arc;

use cb2::Claims;
use serde_json::{Value, json};

use crate::{AccessTokens, Error, Grant, Issued, JwtChecks, JwtVerifier, Services, scope};

/// What is asked of an exchange: the service the new token is for, and more if needed.
#[derive(Clone, Copy, Debug, Default)]
pub struct Ask<'a> {
    /// The service.
    pub audience: &'a str,
    /// Fewer scopes than the old token has, or all when `None`.
    pub scope: Option<&'a str>,
    /// What the caller knows about the JWT.
    pub checks: JwtChecks<'a>,
}

impl<'a> From<&'a str> for Ask<'a> {
    fn from(audience: &'a str) -> Self {
        Self { audience, ..Self::default() }
    }
}

/// Way 1: swaps the JWT of a login provider for a cb2 access token of your own.
#[derive(Debug)]
pub struct Exchange {
    jwts: JwtVerifier,
    tokens: Arc<AccessTokens>,
    services: Services,
    copy: Vec<String>,
}

pub(crate) fn pick(claims: &Claims, names: &[String]) -> Claims {
    names
        .iter()
        .filter_map(|name| claims.get_key_value(name))
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect()
}

impl Exchange {
    /// Takes the JWTs of `jwts` and makes tokens of `tokens` for `services`.
    ///
    /// # Errors
    /// [`Error::Mistake`] without a service.
    pub fn new(jwts: JwtVerifier, tokens: Arc<AccessTokens>, services: impl Into<Services>) -> Result<Self, Error> {
        Ok(Self { jwts, tokens, services: services.into().checked()?, copy: Vec::new() })
    }

    /// Names claims of the JWT to take along.
    #[must_use]
    pub fn copy(mut self, names: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.copy = names.into_iter().map(Into::into).collect();
        self
    }

    /// The new token. `ask` is the name of the service, or an [`Ask`] with more.
    ///
    /// # Errors
    /// Why it was refused.
    pub async fn exchange(&self, token: &str, ask: impl Into<Ask<'_>>) -> Result<Issued, Error> {
        let Ask { audience, scope, checks } = ask.into();
        let service = self.services.get(audience)?;
        let old = self.jwts.verify(token, checks).await?;
        let mut claims = pick(&old.claims, &self.copy);
        let mut origin = json!({ "iss": old.issuer });
        if let Some(jti @ Value::String(_)) = old.claims.get("jti") {
            origin["jti"] = jti.clone();
        }
        claims.insert("origin".to_owned(), origin);
        #[allow(clippy::cast_possible_truncation)]
        let not_after = old.claims.get("exp").and_then(Value::as_f64).map(|exp| exp.floor() as i64);
        self.tokens.issue(&Grant {
            subject: &old.subject,
            client_id: &old.client_id,
            audience,
            scope: Some(&scope::narrow(&old.scope, scope, service.scopes.as_deref())?),
            lifetime: service.lifetime,
            not_after,
            cnf: None,
            claims,
        })
    }
}
