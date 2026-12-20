//! Scopes: names separated by one space.

use crate::{Code, Error};

/// The names in a scope text, each once.
pub(crate) fn names(text: &str) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    for name in text.split(' ').filter(|name| !name.is_empty()) {
        if !found.iter().any(|known| known == name) {
            found.push(name.to_owned());
        }
    }
    found
}

/// What the old token has, cut to what the service allows; asked names have to be among them.
pub(crate) fn narrow(has: &[String], asked: Option<&str>, allowed: Option<&[String]>) -> Result<String, Error> {
    let mut possible = has.iter().filter(|name| allowed.is_none_or(|allowed| allowed.contains(name)));
    let Some(asked) = asked else {
        return Ok(possible.cloned().collect::<Vec<_>>().join(" "));
    };
    let asked = names(asked);
    let possible: Vec<_> = possible.by_ref().collect();
    if asked.iter().any(|name| !possible.contains(&name)) {
        return Err(Error::Refused { code: Code::InvalidScope, reason: "scope" });
    }
    Ok(asked.join(" "))
}
