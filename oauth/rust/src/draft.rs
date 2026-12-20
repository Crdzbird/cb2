use std::fmt;
use std::sync::Arc;

use cb2::Claims;

use crate::access_tokens::OWN;
use crate::{Error, scope};

/// What a token becomes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Becomes {
    /// A cb2 token for one of your services.
    Cb2,
    /// A JWT for a partner.
    Jwt,
}

/// A token before it is made, for a change to alter. What it cannot alter is
/// who makes the token, for whom it is, and that it ends with the old one.
#[derive(Clone, Debug)]
pub struct Draft {
    /// The user.
    pub subject: String,
    /// The client the token is given to.
    pub client_id: String,
    /// What it allows.
    pub scope: Vec<String>,
    /// Its lifetime in seconds, or `None` for the usual.
    pub lifetime: Option<u32>,
    /// Claims of your own.
    pub claims: Claims,
    becomes: Becomes,
    audience: String,
}

/// Alters a token before it is made. It gets the draft and the claims of the
/// old token, which are empty for a new one. An error stops it.
pub type Change = dyn Fn(&mut Draft, &Claims) -> Result<(), Error> + Send + Sync;

/// A change that is kept, with a `Debug` of its own.
#[derive(Clone, Default)]
pub(crate) struct Kept(pub(crate) Option<Arc<Change>>);

impl fmt::Debug for Kept {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.0.is_some() { "a change" } else { "no change" })
    }
}

impl Draft {
    pub(crate) fn new(becomes: Becomes, audience: &str, subject: &str, client_id: &str) -> Self {
        Self {
            subject: subject.to_owned(),
            client_id: client_id.to_owned(),
            scope: Vec::new(),
            lifetime: None,
            claims: Claims::new(),
            becomes,
            audience: audience.to_owned(),
        }
    }

    /// What it becomes.
    #[must_use]
    pub const fn becomes(&self) -> Becomes {
        self.becomes
    }

    /// The service or partner it is for.
    #[must_use]
    pub fn audience(&self) -> &str {
        &self.audience
    }

    /// The draft after every change, and its scope as one text.
    pub(crate) fn changed(
        mut self,
        old: &Claims,
        kept: &Kept,
        change: Option<&Change>,
    ) -> Result<(Self, String), Error> {
        for change in [kept.0.as_deref(), change].into_iter().flatten() {
            change(&mut self, old)?;
        }
        if self.subject.is_empty() {
            return Err(Error::mistake("a token needs a subject"));
        }
        if let Some(name) = OWN.into_iter().find(|name| self.claims.contains_key(*name)) {
            return Err(Error::mistake(format!("{name} is not a claim of your own")));
        }
        let scope = scope::names(&self.scope.join(" ")).join(" ");
        Ok((self, scope))
    }
}
