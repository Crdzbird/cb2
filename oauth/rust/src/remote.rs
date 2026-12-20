//! A key list behind an address: fetched when needed, and again for a key it does not have.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use reqwest::{Client, Url, redirect};
use serde_json::Value;
use tokio::sync::Mutex;

use crate::{Code, Error};

const MAX_BYTES: usize = 1_000_000;
const COOLDOWN: Duration = Duration::from_secs(30);
const FRESH: Duration = Duration::from_secs(600);
const TIMEOUT: Duration = Duration::from_secs(5);

/// The keys of a document by their ids, or `None` when it is no key list.
type Read<K> = Box<dyn Fn(&Value) -> Option<HashMap<String, Arc<K>>> + Send + Sync>;

struct Known<K> {
    keys: HashMap<String, Arc<K>>,
    fetched: Option<Instant>,
}

pub(crate) struct RemoteKeys<K> {
    address: Url,
    client: Client,
    read: Read<K>,
    known: Mutex<Known<K>>,
}

impl<K> fmt::Debug for RemoteKeys<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteKeys").field("address", &self.address.as_str()).finish_non_exhaustive()
    }
}

impl<K> RemoteKeys<K> {
    /// The address is HTTPS, or HTTP on this computer for development.
    pub(crate) fn new(address: &str, read: Read<K>) -> Result<Self, Error> {
        let address = Url::parse(address).map_err(|_| Error::mistake(format!("{address} is no address")))?;
        let here = matches!(address.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
        if address.scheme() != "https" && !(address.scheme() == "http" && here) {
            return Err(Error::mistake(format!("the keys of an issuer have to come over https: {address}")));
        }
        let client = Client::builder().redirect(redirect::Policy::none()).timeout(TIMEOUT).build();
        let client = client.map_err(|error| Error::mistake(format!("no HTTP client: {error}")))?;
        Ok(Self { address, client, read, known: Mutex::new(Known { keys: HashMap::new(), fetched: None }) })
    }

    /// The key with this id. A made-up id makes the list be fetched at most once every 30 seconds.
    pub(crate) async fn find(&self, id: &str) -> Result<Option<Arc<K>>, Error> {
        let mut known = self.known.lock().await;
        let age = known.fetched.map(|at| at.elapsed());
        if age.is_none_or(|age| age > FRESH || (age > COOLDOWN && !known.keys.contains_key(id))) {
            let document = self.fetch().await;
            let keys = document.and_then(|document| (self.read)(&document));
            known.keys = keys.ok_or(Error::Refused { code: Code::TemporarilyUnavailable, reason: "keys" })?;
            known.fetched = Some(Instant::now());
        }
        Ok(known.keys.get(id).cloned())
    }

    async fn fetch(&self) -> Option<Value> {
        let request = self.client.get(self.address.clone()).header("accept", "application/json");
        let mut answer = request.send().await.ok().filter(|answer| answer.status().is_success())?;
        let mut body = Vec::new();
        while let Some(part) = answer.chunk().await.ok()? {
            if body.len() + part.len() > MAX_BYTES {
                return None;
            }
            body.extend_from_slice(&part);
        }
        serde_json::from_slice(&body).ok()
    }

    /// As if the list had been fetched that much earlier.
    #[cfg(test)]
    pub(crate) async fn age(&self, by: Duration) {
        let mut known = self.known.lock().await;
        known.fetched = known.fetched.and_then(|at| at.checked_sub(by));
    }
}
