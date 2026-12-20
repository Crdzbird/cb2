use std::collections::HashMap;

use cb2::Rules;
use serde_json::{Value, json};

use crate::{Ask, Code, Error, Exchange, HandOut, Issued, JwtChecks, Kind};

const GRANT: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const ACCESS_TOKEN: &str = "urn:ietf:params:oauth:token-type:access_token";
const ID_TOKEN: &str = "urn:ietf:params:oauth:token-type:id_token";
const JWT: &str = "urn:ietf:params:oauth:token-type:jwt";

/// The status and the JSON of an answer.
#[derive(Clone, Debug)]
pub struct Answer {
    /// The HTTP status.
    pub status: u16,
    /// The body.
    pub body: Value,
    /// Why it was refused, for your log.
    pub refusal: Option<Error>,
}

/// Ways 1 and 3 at a token endpoint (RFC 8693). With both of them
/// `requested_token_type` chooses.
#[derive(Clone, Copy, Debug, Default)]
pub struct TokenEndpoint<'a> {
    /// Way 1, when the endpoint has it.
    pub exchange: Option<&'a Exchange>,
    /// Way 3, when the endpoint has it.
    pub hand_out: Option<&'a HandOut>,
    /// The nonce of the login an ID token is from.
    pub nonce: Option<&'a str>,
}

const fn refuse(reason: &'static str) -> Error {
    Error::Refused { code: Code::InvalidRequest, reason }
}

type Values<'a> = HashMap<&'a str, &'a str>;

fn parameters<'f>(form: impl IntoIterator<Item = (&'f str, &'f str)>) -> Result<Values<'f>, Error> {
    let mut values = Values::new();
    for (name, value) in form {
        if values.insert(name, value).is_some() {
            return Err(refuse("parameters"));
        }
    }
    let both = values.contains_key("audience") && values.contains_key("resource");
    let given =
        values.get("grant_type") == Some(&GRANT) && values.get("subject_token").is_some_and(|token| !token.is_empty());
    if both || !given || values.contains_key("actor_token") {
        return Err(refuse("parameters"));
    }
    Ok(values)
}

impl TokenEndpoint<'_> {
    /// Answers the form of a request: its names and values, decoded. The
    /// caller has authenticated the client before.
    ///
    /// # Errors
    /// [`Error::Mistake`] alone; a refusal is an answer.
    pub async fn answer<'f>(&self, form: impl IntoIterator<Item = (&'f str, &'f str)>) -> Result<Answer, Error> {
        let swapped = match parameters(form) {
            Ok(values) => self.swap(&values).await,
            Err(refusal) => Err(refusal),
        };
        let (made, kind) = match swapped {
            Ok(made) => made,
            Err(refusal @ Error::Refused { code, .. }) => {
                let status = if code == Code::TemporarilyUnavailable { 503 } else { 400 };
                let name = if code == Code::InvalidToken { "invalid_grant" } else { code.name() };
                return Ok(Answer { status, body: json!({ "error": name }), refusal: Some(refusal) });
            }
            Err(mistake) => return Err(mistake),
        };
        let mut body = json!({
            "access_token": made.token,
            "issued_token_type": kind,
            "token_type": "Bearer",
            "expires_in": made.expires_in,
        });
        if !made.scope.is_empty() {
            body["scope"] = made.scope.into();
        }
        Ok(Answer { status: 200, body, refusal: None })
    }

    async fn swap(&self, values: &Values<'_>) -> Result<(Issued, &'static str), Error> {
        let get = |name: &str| values.get(name).copied();
        let token = get("subject_token").unwrap_or_default();
        let audience = get("audience").or_else(|| get("resource")).unwrap_or_default();
        let given = get("subject_token_type").unwrap_or_default();
        let asked = get("requested_token_type").unwrap_or(ACCESS_TOKEN);
        if let (JWT, ACCESS_TOKEN, Some(way)) = (asked, given, self.hand_out) {
            return Ok((way.exchange(token, audience, get("scope"), Rules::default()).await?, JWT));
        }
        let kind = match given {
            ACCESS_TOKEN => Some(Kind::AccessToken),
            ID_TOKEN => Some(Kind::IdToken),
            JWT => None,
            _ => return Err(refuse("token_type")),
        };
        let way = self.exchange.filter(|_| asked == ACCESS_TOKEN).ok_or(refuse("token_type"))?;
        let checks = JwtChecks { proof_checked: false, nonce: self.nonce, kind };
        Ok((way.exchange(token, Ask { audience, scope: get("scope"), checks }).await?, ACCESS_TOKEN))
    }
}
