use std::sync::Arc;

use cb2::Claims;
use serde_json::{Value, json};

use crate::draft::Kept;
use crate::{AccessTokens, Becomes, Change, Draft, Error, Grant, Issued, JwtChecks, JwtVerifier, Services, scope};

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
    change: Kept,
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
        Ok(Self { jwts, tokens, services: services.into().checked()?, copy: Vec::new(), change: Kept::default() })
    }

    /// Names claims of the JWT to take along.
    #[must_use]
    pub fn copy(mut self, names: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.copy = names.into_iter().map(Into::into).collect();
        self
    }

    /// Sees every token before it is made, and may alter it.
    #[must_use]
    pub fn change(self, change: impl Fn(&mut Draft, &Claims) -> Result<(), Error> + Send + Sync + 'static) -> Self {
        self.kept(Kept(Some(Arc::new(change))))
    }

    pub(crate) fn kept(mut self, change: Kept) -> Self {
        self.change = change;
        self
    }

    /// The new token. `ask` is the name of the service, or an [`Ask`] with more.
    ///
    /// # Errors
    /// Why it was refused.
    pub async fn exchange(&self, token: &str, ask: impl Into<Ask<'_>>) -> Result<Issued, Error> {
        self.swap(token, ask.into(), None).await
    }

    pub(crate) async fn swap(&self, token: &str, ask: Ask<'_>, change: Option<&Change>) -> Result<Issued, Error> {
        let Ask { audience, scope, checks } = ask;
        let service = self.services.get(audience)?;
        let old = self.jwts.verify(token, checks).await?;
        let mut origin = json!({ "iss": old.issuer });
        if let Some(jti @ Value::String(_)) = old.claims.get("jti") {
            origin["jti"] = jti.clone();
        }
        let mut draft = Draft::new(Becomes::Cb2, audience, &old.subject, &old.client_id);
        draft.scope = scope::names(&scope::narrow(&old.scope, scope, service.scopes.as_deref())?);
        draft.lifetime = service.lifetime;
        draft.claims = pick(&old.claims, &self.copy);
        let (draft, scope) = draft.changed(&old.claims, &self.change, change)?;
        let mut claims = draft.claims;
        claims.insert("origin".to_owned(), origin);
        #[allow(clippy::cast_possible_truncation)]
        let not_after = old.claims.get("exp").and_then(Value::as_f64).map(|exp| exp.floor() as i64);
        self.tokens.issue(&Grant {
            scope: Some(&scope),
            lifetime: draft.lifetime,
            not_after,
            claims,
            ..Grant::new(&draft.subject, &draft.client_id, audience)
        })
    }
}
