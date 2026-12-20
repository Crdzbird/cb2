use std::collections::HashMap;
use std::sync::Arc;

use cb2::{Claims, LocalKey, PublicKey, Rules, SecretKey, token};
use serde_json::{Value, json};

use crate::Error;
use crate::remote::RemoteKeys;

/// Bound into every access token of this crate, so that no other cb2 token passes for one.
const IMPLICIT: &[u8] = b"cb2-oauth access token";

/// A key that opens access tokens.
#[derive(Debug)]
pub(crate) enum Opener {
    Shared(LocalKey),
    Public(PublicKey),
}

impl Opener {
    pub(crate) fn open(&self, token: &str, rules: &Rules<'_>) -> Result<Claims, Error> {
        Ok(match self {
            Self::Shared(key) => token::open(token, key, rules, IMPLICIT)?,
            Self::Public(key) => token::verify(token, key, rules, IMPLICIT)?,
        })
    }
}

#[derive(Debug)]
enum Source {
    Here(HashMap<String, Arc<Opener>>),
    Remote(RemoteKeys<Opener>),
}

#[derive(Debug)]
enum Maker {
    Shared(Arc<Opener>),
    Signing(SecretKey),
}

/// The keys of access tokens.
#[derive(Debug)]
pub struct Keys {
    source: Source,
    maker: Option<Maker>,
}

fn by_id(keys: impl IntoIterator<Item = (Option<String>, Opener)>) -> Result<HashMap<String, Arc<Opener>>, Error> {
    let mut found = HashMap::new();
    for (id, key) in keys {
        let taken = id.is_none_or(|id| found.insert(id, Arc::new(key)).is_some());
        if taken {
            return Err(Error::mistake("every key needs an id of its own"));
        }
    }
    if found.is_empty() {
        return Err(Error::mistake("a key is required"));
    }
    Ok(found)
}

impl Keys {
    /// For `cb2.local` tokens. The first key issues, all of them are accepted.
    ///
    /// # Errors
    /// [`Error::Mistake`] without a key, or when two have the same id.
    pub fn shared(keys: impl IntoIterator<Item = LocalKey>) -> Result<Self, Error> {
        let keys: Vec<_> = keys.into_iter().collect();
        let first = keys.first().and_then(LocalKey::key_id);
        let found = by_id(keys.into_iter().map(|key| (key.key_id(), Opener::Shared(key))))?;
        let maker = first.and_then(|id| found.get(&id)).map(|key| Maker::Shared(Arc::clone(key)));
        Ok(Self { source: Source::Here(found), maker })
    }

    /// For `cb2.public` tokens. The first key issues, all of them are accepted.
    ///
    /// # Errors
    /// [`Error::Mistake`] without a key, or when two have the same id.
    pub fn signing(keys: impl IntoIterator<Item = SecretKey>) -> Result<Self, Error> {
        let mut keys = keys.into_iter();
        let current = keys.next().ok_or_else(|| Error::mistake("a key is required"))?;
        let mut halves = vec![public_half(&current)?];
        for key in keys {
            halves.push(public_half(&key)?);
        }
        Ok(Self { maker: Some(Maker::Signing(current)), ..Self::checking(halves)? })
    }

    /// For a service that only checks `cb2.public` tokens.
    ///
    /// # Errors
    /// [`Error::Mistake`] without a key, or when two have the same id.
    pub fn checking(keys: impl IntoIterator<Item = PublicKey>) -> Result<Self, Error> {
        let found = by_id(keys.into_iter().map(|key| (key.key_id(), Opener::Public(key))))?;
        Ok(Self { source: Source::Here(found), maker: None })
    }

    /// The public keys behind the address of a [`key_list`]. It is fetched when
    /// needed, and again for a key it does not have. The address is HTTPS, or
    /// HTTP on this computer.
    ///
    /// # Errors
    /// [`Error::Mistake`] for another address.
    pub fn at(address: &str) -> Result<Self, Error> {
        let remote = RemoteKeys::new(address, Box::new(read))?;
        Ok(Self { source: Source::Remote(remote), maker: None })
    }

    pub(crate) async fn find(&self, id: &str) -> Result<Option<Arc<Opener>>, Error> {
        match &self.source {
            Source::Here(keys) => Ok(keys.get(id).cloned()),
            Source::Remote(remote) => remote.find(id).await,
        }
    }

    pub(crate) fn make(&self, claims: &Claims) -> Result<String, Error> {
        Ok(match &self.maker {
            Some(Maker::Signing(key)) => token::sign(key, claims, IMPLICIT)?,
            Some(Maker::Shared(key)) => match key.as_ref() {
                Opener::Shared(key) => token::seal(key, claims, IMPLICIT)?,
                Opener::Public(_) => return Err(only_checks()),
            },
            None => return Err(only_checks()),
        })
    }

    #[cfg(test)]
    pub(crate) async fn age(&self, by: std::time::Duration) {
        if let Source::Remote(remote) = &self.source {
            remote.age(by).await;
        }
    }
}

fn only_checks() -> Error {
    Error::mistake("these keys can check tokens and not issue them")
}

/// The public half under the id of its secret key, since a token is checked against the id of its key.
fn public_half(key: &SecretKey) -> Result<PublicKey, Error> {
    let id = key.key_id().ok_or_else(|| Error::mistake("every key needs an id of its own"))?;
    Ok(key.public_key()?.with_key_id(&id)?)
}

/// The document with your public keys, for services that check `cb2.public`
/// tokens. Serve it as JSON, and name its address in [`Keys::at`].
///
/// # Errors
/// [`Error::Mistake`] for a key without an id.
pub fn key_list<'a>(keys: impl IntoIterator<Item = &'a SecretKey>) -> Result<Value, Error> {
    let mut list = Vec::new();
    for key in keys {
        let half = public_half(key)?;
        list.push(json!({ "kid": half.key_id(), "key": half.to_paserk() }));
    }
    Ok(json!({ "keys": list }))
}

fn read(document: &Value) -> Option<HashMap<String, Arc<Opener>>> {
    let entries = document.get("keys")?.as_array()?.iter().map(|entry| {
        let id = entry.get("kid")?.as_str()?;
        let key = PublicKey::from_paserk(entry.get("key")?.as_str()?).ok()?.with_key_id(id).ok()?;
        Some((id.to_owned(), Arc::new(Opener::Public(key))))
    });
    entries.collect()
}
