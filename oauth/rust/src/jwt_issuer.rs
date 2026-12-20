use std::fmt;
use std::sync::Arc;

use cb2::Claims;
use jsonwebtoken::{Algorithm, AlgorithmFamily};
use serde_json::Value;

use crate::jwk::{self, ProviderKey};
use crate::remote::RemoteKeys;
use crate::{Error, scope};

/// The kind of a provider's token.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Kind {
    /// What a client calls a service with.
    #[default]
    AccessToken,
    /// What tells a client who signed in.
    IdToken,
}

/// Where the public keys of a provider are.
#[derive(Clone, Debug)]
pub enum KeySet {
    /// The address of its JSON Web Key Set: HTTPS, or HTTP on this computer.
    At(String),
    /// The set itself.
    Here(Value),
}

type Subject = Arc<dyn Fn(&Claims) -> String + Send + Sync>;
type Scopes = Arc<dyn Fn(&Claims) -> Vec<String> + Send + Sync>;

/// A provider whose tokens are accepted.
#[derive(Clone)]
pub struct JwtIssuer {
    pub(crate) issuer: String,
    pub(crate) audience: String,
    pub(crate) algorithms: Vec<Algorithm>,
    pub(crate) key_set: KeySet,
    pub(crate) accepts: Kind,
    pub(crate) token_type: Option<String>,
    pub(crate) name: Option<String>,
    pub(crate) subject: Option<Subject>,
    pub(crate) clients: Vec<String>,
    pub(crate) scopes: Option<Scopes>,
}

impl fmt::Debug for JwtIssuer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JwtIssuer")
            .field("issuer", &self.issuer)
            .field("audience", &self.audience)
            .field("algorithms", &self.algorithms)
            .finish_non_exhaustive()
    }
}

impl JwtIssuer {
    /// A provider by its exact `iss`, what it writes into `aud`, the
    /// signatures accepted and its keys. The audience is the name of your
    /// service, or for ID tokens the id of your client.
    #[must_use]
    pub fn new(issuer: &str, audience: &str, algorithms: impl IntoIterator<Item = Algorithm>, key_set: KeySet) -> Self {
        Self {
            issuer: issuer.to_owned(),
            audience: audience.to_owned(),
            algorithms: algorithms.into_iter().collect(),
            key_set,
            accepts: Kind::AccessToken,
            token_type: None,
            name: None,
            subject: None,
            clients: Vec::new(),
            scopes: None,
        }
    }

    /// The `typ` of its tokens, when it is not `at+jwt`, or `JWT` for ID tokens.
    #[must_use]
    pub fn token_type(mut self, name: &str) -> Self {
        self.token_type = Some(name.to_owned());
        self
    }

    /// Puts this name before its users, as in `google|123`, so that no user of
    /// one provider is taken for a user of another.
    #[must_use]
    pub fn name(mut self, name: &str) -> Self {
        self.name = Some(name.to_owned());
        self
    }

    /// Makes the subject of your token itself, out of the claims. With more
    /// than one issuer each needs this or a [`Self::name`] of its own.
    #[must_use]
    pub fn subject(mut self, of: impl Fn(&Claims) -> String + Send + Sync + 'static) -> Self {
        self.subject = Some(Arc::new(of));
        self
    }

    /// Takes its ID tokens in place of its access tokens, for signing in.
    /// `scopes` is what a user who signed in gets.
    #[must_use]
    pub fn id_tokens(self, scopes: impl IntoIterator<Item = &'static str>) -> Self {
        let scopes: Vec<String> = scopes.into_iter().map(str::to_owned).collect();
        self.id_tokens_with(move |_| scopes.clone())
    }

    /// Like [`Self::id_tokens`], with scopes that depend on the claims.
    #[must_use]
    pub fn id_tokens_with(mut self, scopes: impl Fn(&Claims) -> Vec<String> + Send + Sync + 'static) -> Self {
        self.accepts = Kind::IdToken;
        self.scopes = Some(Arc::new(scopes));
        self
    }

    /// Other clients of yours that may stand in `azp` of an ID token, such as a phone app.
    #[must_use]
    pub fn clients(mut self, ids: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.clients = ids.into_iter().map(Into::into).collect();
        self
    }
}

const ACCESS_TOKEN: &str = "at+jwt";
const ID_TOKEN_CLAIMS: [&str; 4] = ["nonce", "at_hash", "c_hash", "s_hash"];
const CLIENT_CLAIMS: [&str; 4] = ["client_id", "azp", "appid", "cid"];

#[derive(Debug)]
enum Source {
    Here(std::collections::HashMap<String, Arc<ProviderKey>>),
    Remote(RemoteKeys<ProviderKey>),
}

impl fmt::Debug for ProviderKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProviderKey").finish_non_exhaustive()
    }
}

/// An issuer that was looked over, with its keys.
#[derive(Debug)]
pub(crate) struct Issuer {
    pub(crate) given: JwtIssuer,
    pub(crate) token_type: String,
    source: Source,
}

/// `application/at+jwt` and `at+jwt` are the same type.
pub(crate) fn type_name(name: &str) -> String {
    let name = name.to_ascii_lowercase();
    name.strip_prefix("application/").map_or_else(|| name.clone(), str::to_owned)
}

fn text<'a>(claims: &'a Claims, name: &str) -> Option<&'a str> {
    claims.get(name).and_then(Value::as_str).filter(|text| !text.is_empty())
}

impl Issuer {
    pub(crate) fn new(given: JwtIssuer) -> Result<Self, Error> {
        let name = given.issuer.clone();
        if name.is_empty() || given.audience.is_empty() {
            return Err(Error::mistake("an issuer needs its name and an audience"));
        }
        let shared = given.algorithms.iter().any(|algorithm| algorithm.family() == AlgorithmFamily::Hmac);
        if given.algorithms.is_empty() || shared {
            return Err(Error::mistake(format!("name the algorithms of {name}, all of them for a key pair")));
        }
        if given.accepts == Kind::AccessToken && !given.clients.is_empty() {
            return Err(Error::mistake("clients are for an issuer whose ID tokens are taken"));
        }
        let usual = if given.accepts == Kind::IdToken { "jwt" } else { ACCESS_TOKEN };
        let token_type = given.token_type.as_deref().map_or_else(|| usual.to_owned(), type_name);
        let source = match &given.key_set {
            KeySet::Here(document) => {
                Source::Here(jwk::read(document, &name).ok_or_else(|| Error::mistake("this is no JSON Web Key Set"))?)
            }
            KeySet::At(address) => {
                Source::Remote(RemoteKeys::new(address, Box::new(move |document| jwk::read(document, &name)))?)
            }
        };
        Ok(Self { given, token_type, source })
    }

    pub(crate) async fn find(&self, id: &str) -> Result<Option<Arc<ProviderKey>>, Error> {
        match &self.source {
            Source::Here(keys) => Ok(keys.get(id).cloned()),
            Source::Remote(remote) => remote.find(id).await,
        }
    }

    /// The client the token was given to, when it is the kind of token this issuer is named for.
    pub(crate) fn client(&self, claims: &Claims, proof_checked: bool, nonce: Option<&str>) -> Result<String, Error> {
        if self.given.accepts == Kind::IdToken {
            return self.client_of_id_token(claims, nonce);
        }
        let marked = claims.get("typ").is_some_and(|typ| typ == "ID")
            || ID_TOKEN_CLAIMS.into_iter().any(|name| claims.contains_key(name));
        if self.token_type != ACCESS_TOKEN && marked {
            return Err(Error::token("id_token"));
        }
        let client = CLIENT_CLAIMS.into_iter().find_map(|name| text(claims, name));
        let client = client.filter(|_| text(claims, "sub").is_some()).ok_or(Error::token("missing_claim"))?;
        if claims.contains_key("cnf") && !proof_checked {
            return Err(Error::token("sender_constrained"));
        }
        Ok(client.to_owned())
    }

    fn client_of_id_token(&self, claims: &Claims, nonce: Option<&str>) -> Result<String, Error> {
        let several = claims.get("aud").and_then(Value::as_array).is_some_and(|all| all.len() > 1);
        let client = match claims.get("azp") {
            Some(azp) => {
                azp.as_str().filter(|id| *id == self.given.audience || self.given.clients.iter().any(|own| own == id))
            }
            None => (!several).then_some(self.given.audience.as_str()),
        };
        let client = client.ok_or(Error::token("client"))?;
        let bearer = claims.get("typ").is_some_and(|typ| typ == "Bearer");
        if bearer || claims.contains_key("scope") || claims.contains_key("scp") {
            return Err(Error::token("access_token"));
        }
        if claims.get("nonce") != nonce.map(Value::from).as_ref() {
            return Err(Error::token("nonce"));
        }
        if text(claims, "sub").is_none() {
            return Err(Error::token("missing_claim"));
        }
        if claims.contains_key("cnf") {
            return Err(Error::token("sender_constrained"));
        }
        Ok(client.to_owned())
    }

    /// The scopes the token has, or for an ID token those this issuer is given.
    pub(crate) fn scope(&self, claims: &Claims) -> Vec<String> {
        if let Some(scopes) = &self.given.scopes {
            return scopes(claims);
        }
        match claims.get("scope").or_else(|| claims.get("scp")) {
            Some(Value::String(text)) => scope::names(text),
            Some(Value::Array(all)) => {
                scope::names(&all.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(" "))
            }
            _ => Vec::new(),
        }
    }
}
