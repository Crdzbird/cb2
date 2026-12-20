use cb2::Claims;
use serde_json::{Value, json};

use crate::exchange::pick;
use crate::{AccessTokens, Code, Error, clock};

/// Way 2: what the login server answers to a service that asks about a token
/// (RFC 7662). `audience` is the service that asks, which the caller has
/// authenticated; a token for another one is not active to it.
///
/// # Errors
/// [`Code::TemporarilyUnavailable`] when the keys could not be fetched.
pub async fn introspect(tokens: &AccessTokens, token: &str, audience: &str) -> Result<Value, Error> {
    let opened = match tokens.verify(token, audience).await {
        Err(Error::Refused { code: Code::InvalidToken, .. }) => return Ok(json!({ "active": false })),
        opened => opened?,
    };
    let mut answer: Claims = pick(&opened, &["iss", "sub", "aud", "jti", "client_id", "scope"].map(str::to_owned));
    answer.insert("active".to_owned(), true.into());
    answer.insert("token_type".to_owned(), "Bearer".into());
    for name in ["exp", "iat"] {
        answer.insert(name.to_owned(), clock::seconds(&opened, name)?.into());
    }
    Ok(Value::Object(answer))
}
