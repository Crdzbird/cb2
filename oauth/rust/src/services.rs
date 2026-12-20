use std::collections::HashMap;

use crate::{Code, Error};

/// A service tokens may be made for.
#[derive(Clone, Debug, Default)]
pub struct Service {
    /// The scopes its tokens may have, all when `None`.
    pub scopes: Option<Vec<String>>,
    /// The lifetime of its tokens in seconds, when it is not the usual one.
    pub lifetime: Option<u32>,
}

/// The services tokens may be made for, by their names.
#[derive(Clone, Debug, Default)]
pub struct Services(HashMap<String, Service>);

impl Services {
    /// Adds a service with limits of its own.
    #[must_use]
    pub fn with(mut self, name: &str, service: Service) -> Self {
        self.0.insert(name.to_owned(), service);
        self
    }

    pub(crate) fn checked(self) -> Result<Self, Error> {
        if self.0.is_empty() {
            return Err(Error::mistake("name the services tokens may be made for"));
        }
        Ok(self)
    }

    pub(crate) fn names(&self) -> Vec<String> {
        self.0.keys().cloned().collect()
    }

    pub(crate) fn get(&self, name: &str) -> Result<&Service, Error> {
        self.0.get(name).ok_or(Error::Refused { code: Code::InvalidTarget, reason: "audience" })
    }
}

impl<'a, const N: usize> From<[&'a str; N]> for Services {
    fn from(names: [&'a str; N]) -> Self {
        Self(names.into_iter().map(|name| (name.to_owned(), Service::default())).collect())
    }
}
