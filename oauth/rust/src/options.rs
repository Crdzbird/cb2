use std::fmt;

use cb2::Rules;

use crate::{Change, JwtChecks};

/// What is special about one call of a [`Bridge`](crate::Bridge).
#[derive(Default)]
#[must_use]
pub struct Options<'a> {
    pub(crate) scope: Option<&'a str>,
    pub(crate) change: Option<&'a Change>,
    pub(crate) rules: Rules<'a>,
    pub(crate) checks: JwtChecks<'a>,
}

impl fmt::Debug for Options<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Options").field("scope", &self.scope).field("rules", &self.rules).finish_non_exhaustive()
    }
}

impl<'a> Options<'a> {
    /// Nothing special.
    pub fn new() -> Self {
        Self::default()
    }

    /// Asks for fewer scopes than the old token has, or with `open` names
    /// what the token has to allow.
    pub fn scope(mut self, scope: &'a str) -> Self {
        self.scope = Some(scope);
        self
    }

    /// Alters this one token.
    pub fn change(mut self, change: &'a Change) -> Self {
        self.change = Some(change);
        self
    }

    /// Gives the proof of a cb2 token tied to a client.
    pub fn rules(mut self, rules: Rules<'a>) -> Self {
        self.rules = rules;
        self
    }

    /// Says what you know about a JWT, such as the nonce of a login.
    pub fn checks(mut self, checks: JwtChecks<'a>) -> Self {
        self.checks = checks;
        self
    }
}
