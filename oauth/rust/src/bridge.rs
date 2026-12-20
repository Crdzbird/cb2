use std::sync::Arc;

use cb2::{Claims, LocalKey, SecretKey};
use jsonwebtoken::jwk::Jwk;
use jsonwebtoken::{Algorithm, EncodingKey};
use serde_json::{Value, json};

use crate::access_tokens::OWN;
use crate::draft::Kept;
use crate::{
    AccessTokens, Answer, Ask, Becomes, Draft, Error, Exchange, Expect, Grant, HandOut, JwtIssuer, JwtVerifier, Keys,
    Options, Services, Signing, TokenEndpoint, clock, introspect, key_list, scope,
};

/// The key pair your JWTs are signed with, made for this alone.
#[derive(Clone)]
pub struct SigningKey {
    /// The private key, such as `EncodingKey::from_ec_pem(..)`.
    pub key: EncodingKey,
    /// Its id in your JSON Web Key Set.
    pub key_id: String,
    /// The signature, such as `ES256`.
    pub algorithm: Algorithm,
}

/// Collects what a [`Bridge`] needs.
#[derive(Default)]
#[must_use]
pub struct BridgeBuilder {
    issuer: String,
    keys: Vec<String>,
    keys_at: Option<String>,
    trust: Vec<JwtIssuer>,
    services: Services,
    partners: Option<(Services, SigningKey)>,
    change: Kept,
}

impl BridgeBuilder {
    /// Adds the `kcb2.local` or `kcb2.secret` text of a key. The first makes
    /// tokens, all are accepted, and all are of one kind.
    pub fn key(mut self, text: &str) -> Self {
        self.keys.push(text.to_owned());
        self
    }

    /// For a service that only checks: the address of the issuer's
    /// [`Bridge::public_keys`], in place of a key.
    pub fn keys_at(mut self, address: &str) -> Self {
        self.keys_at = Some(address.to_owned());
        self
    }

    /// Adds a login provider whose JWTs you take; see [`providers`](crate::providers).
    pub fn trust(mut self, provider: JwtIssuer) -> Self {
        self.trust.push(provider);
        self
    }

    /// Names what tokens may be for.
    pub fn services(mut self, services: impl Into<Services>) -> Self {
        self.services = services.into();
        self
    }

    /// Names the outside services that get a JWT, and the key it is signed with.
    pub fn partners(mut self, partners: impl Into<Services>, signing: SigningKey) -> Self {
        self.partners = Some((partners.into(), signing));
        self
    }

    /// Sees every token before it is made, and may alter it.
    pub fn change(mut self, change: impl Fn(&mut Draft, &Claims) -> Result<(), Error> + Send + Sync + 'static) -> Self {
        self.change = Kept(Some(Arc::new(change)));
        self
    }

    /// Makes the bridge.
    ///
    /// # Errors
    /// [`Error::Mistake`] when something is missing or unsafe.
    pub fn build(self) -> Result<Bridge, Error> {
        let (keys, pairs) = match (&self.keys_at, self.keys.as_slice()) {
            (Some(address), []) => (Keys::at(address)?, Vec::new()),
            (None, [_, ..]) => read_keys(&self.keys)?,
            _ => return Err(Error::mistake("give either a key or keys_at")),
        };
        let tokens = Arc::new(AccessTokens::new(&self.issuer, keys)?);
        let services = self.services.checked()?;
        let mut bridge =
            Bridge { tokens, pairs, services, change: self.change, exchange: None, hand_out: None, signing: None };
        if !self.trust.is_empty() {
            let exchange =
                Exchange::new(JwtVerifier::new(self.trust)?, Arc::clone(&bridge.tokens), bridge.services.clone())?;
            bridge.exchange = Some(exchange.kept(bridge.change.clone()));
        }
        if let Some((partners, signing)) = self.partners {
            let SigningKey { key, key_id, algorithm } = signing.clone();
            let way = Signing { issuer: self.issuer, key, key_id, algorithm };
            let hand_out = HandOut::new(Arc::clone(&bridge.tokens), bridge.services.names(), way, partners)?;
            bridge.hand_out = Some(hand_out.kept(bridge.change.clone()));
            bridge.signing = Some(signing);
        }
        Ok(bridge)
    }
}

impl std::fmt::Debug for BridgeBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BridgeBuilder").field("issuer", &self.issuer).finish_non_exhaustive()
    }
}

fn read_keys(texts: &[String]) -> Result<(Keys, Vec<SecretKey>), Error> {
    let read = || texts.iter().map(|text| SecretKey::from_paserk(text)).collect::<Result<Vec<_>, _>>();
    if texts.iter().all(|text| text.starts_with("kcb2.secret.")) {
        return Ok((Keys::signing(read()?)?, read()?));
    }
    let shared: Result<Vec<_>, _> = texts.iter().map(|text| LocalKey::from_paserk(text)).collect();
    let shared = shared.map_err(|_| Error::mistake("keys are all kcb2.local or all kcb2.secret texts"))?;
    Ok((Keys::shared(shared)?, Vec::new()))
}

/// Everything of this crate behind one value: JWTs become cb2 tokens, cb2
/// tokens become JWTs, and either can be changed on the way.
pub struct Bridge {
    tokens: Arc<AccessTokens>,
    pairs: Vec<SecretKey>,
    services: Services,
    change: Kept,
    exchange: Option<Exchange>,
    hand_out: Option<HandOut>,
    signing: Option<SigningKey>,
}

impl std::fmt::Debug for Bridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Bridge").field("tokens", &self.tokens).finish_non_exhaustive()
    }
}

/// The token itself, of a token or of a whole Authorization header.
fn bare(token: &str) -> &str {
    let (scheme, rest) = token.split_once(' ').unwrap_or_default();
    if scheme.eq_ignore_ascii_case("bearer") { rest.trim_start() } else { token }
}

impl Bridge {
    /// Starts a bridge. `issuer` is your own name in the tokens.
    pub fn builder(issuer: &str) -> BridgeBuilder {
        BridgeBuilder { issuer: issuer.to_owned(), ..BridgeBuilder::default() }
    }

    /// A provider's JWT becomes a cb2 token for a service.
    ///
    /// # Errors
    /// Why it was refused, or what a change answered.
    #[allow(clippy::wrong_self_convention)]
    pub async fn from_jwt(&self, jwt: &str, service: &str, options: Options<'_>) -> Result<String, Error> {
        let way = self.exchange.as_ref().ok_or_else(|| Error::mistake("no login provider is trusted"))?;
        let ask = Ask { audience: service, scope: options.scope, checks: options.checks };
        Ok(way.swap(bare(jwt), ask, options.change).await?.token)
    }

    /// A cb2 token becomes a JWT for a partner.
    ///
    /// # Errors
    /// Why it was refused, or what a change answered.
    pub async fn to_jwt(&self, token: &str, partner: &str, options: Options<'_>) -> Result<String, Error> {
        let way = self.hand_out.as_ref().ok_or_else(no_partners)?;
        Ok(way.swap(bare(token), partner, options.scope, options.rules, options.change).await?.token)
    }

    /// A cb2 token becomes another one, for the same or another service. It
    /// ends when the old one does.
    ///
    /// # Errors
    /// Why it was refused, or what a change answered.
    pub async fn change(&self, token: &str, service: &str, options: Options<'_>) -> Result<String, Error> {
        let limits = self.services.get(service)?;
        let names = self.services.names();
        let expect = Expect::any_of(names.iter().map(String::as_str)).rules(options.rules);
        let old = self.tokens.verify(bare(token), expect).await?;
        let text = |name: &str| old.get(name).and_then(Value::as_str);
        let has = scope::names(text("scope").unwrap_or_default());
        let mut draft =
            Draft::new(Becomes::Cb2, service, text("sub").unwrap_or_default(), text("client_id").unwrap_or_default());
        draft.scope = scope::names(&scope::narrow(&has, options.scope, limits.scopes.as_deref())?);
        draft.lifetime = limits.lifetime;
        draft.claims.clone_from(&old);
        draft.claims.retain(|name, _| name != "origin" && !OWN.contains(&name.as_str()));
        let (draft, scope) = draft.changed(&old, &self.change, options.change)?;
        let mut claims = draft.claims;
        if let Some(origin) = old.get("origin") {
            claims.insert("origin".to_owned(), origin.clone());
        }
        let grant = Grant {
            scope: Some(&scope),
            lifetime: draft.lifetime,
            not_after: Some(clock::seconds(&old, "exp")?),
            cnf: text("cnf"),
            claims,
            ..Grant::new(&draft.subject, &draft.client_id, service)
        };
        Ok(self.tokens.issue(&grant)?.token)
    }

    /// A new cb2 token for a user you signed in yourself.
    ///
    /// # Errors
    /// A refusal for a service that was not named, or what a change answered.
    pub fn issue(&self, grant: &Grant<'_>) -> Result<String, Error> {
        let limits = self.services.get(grant.audience)?;
        let has = scope::names(grant.scope.unwrap_or_default());
        let mut draft = Draft::new(Becomes::Cb2, grant.audience, grant.subject, grant.client_id);
        draft.scope = scope::names(&scope::narrow(&has, grant.scope, limits.scopes.as_deref())?);
        draft.lifetime = grant.lifetime.or(limits.lifetime);
        draft.claims.clone_from(&grant.claims);
        let (draft, scope) = draft.changed(&Claims::new(), &self.change, None)?;
        let grant = Grant {
            subject: &draft.subject,
            client_id: &draft.client_id,
            scope: Some(&scope),
            lifetime: draft.lifetime,
            claims: draft.claims,
            ..grant.clone()
        };
        Ok(self.tokens.issue(&grant)?.token)
    }

    /// The claims of a cb2 token, or of an Authorization header with one, for
    /// the service that asks.
    ///
    /// # Errors
    /// Why it was refused.
    pub async fn open(&self, token: &str, service: &str, options: Options<'_>) -> Result<Claims, Error> {
        let expect = Expect::audience(service).scope(options.scope.unwrap_or_default()).rules(options.rules);
        self.tokens.verify(bare(token), expect).await
    }

    /// What to tell a service that asks whether a token is good (RFC 7662).
    ///
    /// # Errors
    /// When the keys could not be fetched.
    pub async fn introspect(&self, token: &str, service: &str) -> Result<Value, Error> {
        introspect(&self.tokens, bare(token), service).await
    }

    /// Answers the form of a request to a token endpoint (RFC 8693) in both
    /// directions. `nonce` is the one of the login an ID token is from.
    ///
    /// # Errors
    /// [`Error::Mistake`] alone; a refusal is an answer.
    pub async fn answer<'f>(
        &self,
        form: impl IntoIterator<Item = (&'f str, &'f str)>,
        nonce: Option<&str>,
    ) -> Result<Answer, Error> {
        let endpoint = TokenEndpoint { exchange: self.exchange.as_ref(), hand_out: self.hand_out.as_ref(), nonce };
        endpoint.answer(form).await
    }

    /// The public half of your signing key as a JSON Web Key Set, for your partners.
    ///
    /// # Errors
    /// [`Error::Mistake`] without partners.
    pub fn jwks(&self) -> Result<Value, Error> {
        let signing = self.signing.as_ref().ok_or_else(no_partners)?;
        let mut key = Jwk::from_encoding_key(&signing.key, signing.algorithm)
            .ok()
            .and_then(|key| serde_json::to_value(key).ok())
            .ok_or_else(|| Error::mistake("the signing key does not give its public half"))?;
        key["kid"] = signing.key_id.as_str().into();
        key["use"] = "sig".into();
        Ok(json!({ "keys": [key] }))
    }

    /// The document with your public cb2 keys, for services that check
    /// `cb2.public` tokens with [`BridgeBuilder::keys_at`].
    ///
    /// # Errors
    /// [`Error::Mistake`] when a key cannot be published.
    pub fn public_keys(&self) -> Result<Value, Error> {
        key_list(&self.pairs)
    }
}

fn no_partners() -> Error {
    Error::mistake("partners are needed to hand out JWTs")
}
