//! The cases every implementation of docs/OAUTH.md answers the same way.

use std::fs;
use std::sync::Arc;

use cb2::{LocalKey, PublicKey};
use jsonwebtoken::Algorithm;
use serde_json::{Value, json};

use super::ME;
use crate::{
    AccessTokens, Ask, Code, Error, Exchange, Expect, JwtChecks, JwtIssuer, JwtVerifier, KeySet, Keys, Kind, Service,
    Services, introspect,
};

fn cases() -> (Value, i64) {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../vectors/cases.json");
    let all: Value = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
    let now = all["now"].as_i64().unwrap();
    (all, now)
}

fn list<'a>(from: &'a Value, name: &str) -> &'a [Value] {
    from[name].as_array().map_or(&[], Vec::as_slice)
}

fn text<'a>(from: &'a Value, name: &str) -> &'a str {
    from[name].as_str().unwrap_or_default()
}

fn texts(from: &Value, name: &str) -> Vec<String> {
    list(from, name).iter().map(|item| item.as_str().unwrap().to_owned()).collect()
}

fn issuer(given: &Value) -> JwtIssuer {
    let algorithms: Vec<Algorithm> = texts(given, "algorithms").iter().map(|name| name.parse().unwrap()).collect();
    let prefix = text(given, "subject_prefix").to_owned();
    let keys = KeySet::Here(given["jwks"].clone());
    let mut issuer = JwtIssuer::new(text(given, "issuer"), text(given, "audience"), algorithms, keys)
        .subject(move |claims| format!("{prefix}{}", claims["sub"].as_str().unwrap()));
    if let Some(name) = given["type"].as_str() {
        issuer = issuer.token_type(name);
    }
    if text(given, "accepts") == "id_token" {
        let scopes = texts(given, "scopes");
        issuer = issuer.id_tokens_with(move |_| scopes.clone()).clients(texts(given, "clients"));
    }
    issuer
}

fn verifier(all: &Value, now: i64) -> JwtVerifier {
    JwtVerifier::new(list(all, "issuers").iter().map(issuer)).unwrap().clock(move || now)
}

fn tokens(keys: Keys, now: i64) -> Arc<AccessTokens> {
    Arc::new(AccessTokens::new(ME, keys).unwrap().clock(move || now))
}

fn local(all: &Value, now: i64) -> Arc<AccessTokens> {
    let key = LocalKey::from_paserk(text(&all["access_tokens"], "local_key")).unwrap();
    tokens(Keys::shared([key]).unwrap(), now)
}

fn reason(error: &Error) -> (&'static str, &'static str) {
    let (code, reason) = error.refusal().unwrap();
    (code.name(), reason)
}

#[tokio::test]
async fn jwts() {
    let (all, now) = cases();
    let verifier = verifier(&all, now);
    for case in list(&all, "jwts") {
        let checks = &case["checks"];
        let kind = match text(checks, "kind") {
            "access_token" => Some(Kind::AccessToken),
            "id_token" => Some(Kind::IdToken),
            _ => None,
        };
        let checks = JwtChecks { proof_checked: false, nonce: checks["nonce"].as_str(), kind };
        let found = verifier.verify(text(case, "token"), checks).await;
        match (found, case["refused"].as_str()) {
            (Err(error), Some(refused)) => {
                assert_eq!(reason(&error), ("invalid_token", refused), "{}", case["name"]);
            }
            (Ok(found), None) => {
                let found = json!({ "subject": found.subject, "client_id": found.client_id, "scope": found.scope });
                assert_eq!(found, case["accepted"], "{}", case["name"]);
            }
            (found, _) => panic!("{}: {found:?}", case["name"]),
        }
    }
}

#[tokio::test]
async fn exchanges() {
    let (all, now) = cases();
    let tokens = local(&all, now);
    let services = all["services"].as_object().unwrap().iter().fold(Services::default(), |services, (name, limits)| {
        let scopes = limits["scopes"].is_array().then(|| texts(limits, "scopes"));
        let lifetime = limits["lifetime"].as_u64().map(|seconds| u32::try_from(seconds).unwrap());
        services.with(name, Service { scopes, lifetime })
    });
    let exchange = Exchange::new(verifier(&all, now), Arc::clone(&tokens), services).unwrap().copy(["email"]);
    for case in list(&all, "exchange") {
        let jwt = list(&all, "jwts").iter().find(|jwt| jwt["name"] == case["jwt"]).unwrap();
        let audience = text(case, "audience");
        let ask = Ask { audience, scope: case["asked"].as_str(), checks: JwtChecks::default() };
        let made = exchange.exchange(text(jwt, "token"), ask).await;
        if let Some(error) = case["error"].as_str() {
            assert_eq!(reason(&made.unwrap_err()).0, error, "{}", case["name"]);
            continue;
        }
        let made = made.unwrap();
        assert_eq!((made.scope.as_str(), Some(made.expires_in)), (text(case, "scope"), case["expires_in"].as_i64()));
        let claims = tokens.verify(&made.token, audience).await.unwrap();
        assert_eq!(claims["email"], "user@example.com");
        assert!(claims["origin"]["iss"].is_string());
    }
}

#[tokio::test]
async fn access_tokens() {
    let (all, now) = cases();
    let local = local(&all, now);
    let key = PublicKey::from_paserk(text(&all["access_tokens"], "public_key")).unwrap();
    let signed = tokens(Keys::checking([key]).unwrap(), now);
    for case in list(&all["access_tokens"], "tokens") {
        let token = text(case, "token");
        let tokens = if token.starts_with("cb2.public.") { &signed } else { &local };
        let opened = tokens.verify(token, Expect::audience("orders").scope("read")).await;
        let answer = introspect(tokens, token, "orders").await.unwrap();
        if let Some(refused) = case["refused"].as_str() {
            assert_eq!(opened.unwrap_err().refusal().unwrap().0, Code::InvalidToken);
            assert_eq!(answer, json!({ "active": false }), "{refused}");
            let again = tokens.verify(token, "orders").await;
            assert_eq!(reason(&again.unwrap_err()).1, refused, "{}", case["name"]);
            continue;
        }
        let opened = opened.unwrap();
        for name in ["sub", "client_id", "scope", "exp"] {
            assert_eq!(opened[name], case["claims"][name], "{}", case["name"]);
        }
        assert_eq!(answer["exp"], now + 900);
    }
}
