use std::fmt;
use std::sync::Arc;

use cb2::Rules;
use jsonwebtoken::{Algorithm, AlgorithmFamily, EncodingKey, Header, encode};
use serde_json::Value;
use uuid::Uuid;

use crate::clock::{self, Clock};
use crate::exchange::pick;
use crate::{AccessTokens, Error, Expect, Issued, Services, scope};

const LIFETIME: u32 = 300;

/// How the JWT of way 3 is signed.
#[derive(Clone)]
pub struct Signing {
    /// Your issuer.
    pub issuer: String,
    /// The private key of a pair made for this alone.
    pub key: EncodingKey,
    /// The id of the key in your JSON Web Key Set.
    pub key_id: String,
    /// The signature, such as `ES256`.
    pub algorithm: Algorithm,
}

impl fmt::Debug for Signing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Signing").field("issuer", &self.issuer).field("key_id", &self.key_id).finish_non_exhaustive()
    }
}

/// Way 3: swaps a cb2 access token for a short JWT that an outside service understands.
pub struct HandOut {
    tokens: Arc<AccessTokens>,
    accepts: Vec<String>,
    signing: Signing,
    services: Services,
    copy: Vec<String>,
    lifetime: u32,
    clock: Clock,
}

impl fmt::Debug for HandOut {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HandOut").field("accepts", &self.accepts).finish_non_exhaustive()
    }
}

impl HandOut {
    /// `accepts` are the audiences whose tokens may be swapped, `services`
    /// the outside services. The JWTs live five minutes unless
    /// [`Self::lifetime`] says otherwise.
    ///
    /// # Errors
    /// [`Error::Mistake`] when something is missing, or the algorithm is one
    /// with a shared secret.
    pub fn new(
        tokens: Arc<AccessTokens>,
        accepts: impl IntoIterator<Item = impl Into<String>>,
        signing: Signing,
        services: impl Into<Services>,
    ) -> Result<Self, Error> {
        let accepts: Vec<String> = accepts.into_iter().map(Into::into).collect();
        if accepts.is_empty() {
            return Err(Error::mistake("name the audiences whose tokens may be swapped"));
        }
        let shared = signing.algorithm.family() == AlgorithmFamily::Hmac;
        if shared || signing.issuer.is_empty() || signing.key_id.is_empty() {
            return Err(Error::mistake("signing needs an issuer, a key id and the algorithm of a key pair"));
        }
        let services = services.into().checked()?;
        Ok(Self { tokens, accepts, signing, services, copy: Vec::new(), lifetime: LIFETIME, clock: clock::system() })
    }

    /// Names claims of the cb2 token to take along.
    #[must_use]
    pub fn copy(mut self, names: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.copy = names.into_iter().map(Into::into).collect();
        self
    }

    /// Sets how long the JWTs live, in seconds.
    #[must_use]
    pub const fn lifetime(mut self, seconds: u32) -> Self {
        self.lifetime = seconds;
        self
    }

    /// The JWT for one outside service, with fewer scopes when asked.
    /// `rules` has the proof of a token tied to a client.
    ///
    /// # Errors
    /// Why it was refused.
    pub async fn exchange(
        &self,
        token: &str,
        audience: &str,
        scope: Option<&str>,
        rules: Rules<'_>,
    ) -> Result<Issued, Error> {
        let service = self.services.get(audience)?;
        let expect = Expect::any_of(self.accepts.iter().map(String::as_str)).rules(rules);
        let old = self.tokens.verify(token, expect).await?;
        let at = (self.clock)();
        let end = at + i64::from(service.lifetime.unwrap_or(self.lifetime));
        let end = end.min(clock::seconds(&old, "exp")?);
        let has = scope::names(old.get("scope").and_then(Value::as_str).unwrap_or_default());
        let scope = scope::narrow(&has, scope, service.scopes.as_deref())?;
        let mut claims = pick(&old, &self.copy);
        let mut put = |name: &str, value: Value| claims.insert(name.to_owned(), value);
        put("iss", self.signing.issuer.as_str().into());
        put("aud", audience.into());
        put("exp", end.into());
        put("iat", at.into());
        put("jti", Uuid::new_v4().to_string().into());
        for name in ["sub", "client_id"] {
            put(name, old.get(name).cloned().ok_or(Error::token("claims_malformed"))?);
        }
        claims.remove("scope");
        if !scope.is_empty() {
            claims.insert("scope".to_owned(), scope.as_str().into());
        }
        let mut header = Header::new(self.signing.algorithm);
        (header.typ, header.kid) = (Some("at+jwt".to_owned()), Some(self.signing.key_id.clone()));
        let token = encode(&header, &claims, &self.signing.key);
        let token = token.map_err(|error| Error::mistake(format!("the JWT cannot be signed: {error}")))?;
        Ok(Issued { token, expires_in: end - at, scope })
    }
}
