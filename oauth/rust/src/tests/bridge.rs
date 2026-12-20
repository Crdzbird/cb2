use std::sync::{Arc, Mutex};

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
use cb2::{Claims, LocalKey, SecretKey};
use jsonwebtoken::jwk::Jwk;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Validation, decode};
use serde_json::{Value, json};

use super::{ME, PARTNER, issuer, jwt, mistake, refused};
use crate::providers::{auth0, entra, google, keycloak};
use crate::{
    Becomes, Bridge, BridgeBuilder, Code, Draft, Error, Grant, JwtVerifier, KeySet, Options, Services, SigningKey,
    clock,
};

fn signing() -> SigningKey {
    let pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
    let key = EncodingKey::from_ec_der(pair.to_pkcs8v1().unwrap().as_ref());
    SigningKey { key, key_id: "me-1".into(), algorithm: Algorithm::ES256 }
}

fn without_key() -> BridgeBuilder {
    Bridge::builder(ME).trust(issuer().name("login")).services(["orders", "billing"]).partners([PARTNER], signing())
}

fn builder() -> BridgeBuilder {
    without_key().key(&LocalKey::generate().unwrap().to_paserk())
}

fn login() -> String {
    jwt("1", &json!({}))
}

fn read_out(own: &Bridge, token: &str) -> Value {
    let key: Jwk = serde_json::from_value(own.jwks().unwrap()["keys"][0].clone()).unwrap();
    assert_eq!(key.common.key_id.as_deref(), Some("me-1"));
    let mut rules = Validation::new(Algorithm::ES256);
    rules.set_audience(&[PARTNER]);
    rules.set_issuer(&[ME]);
    decode(token, &DecodingKey::from_jwk(&key).unwrap(), &rules).unwrap().claims
}

fn left(claims: &Claims) -> i64 {
    clock::seconds(claims, "exp").unwrap() - clock::system()()
}

#[tokio::test]
async fn there_and_back() {
    let own = builder().build().unwrap();
    let header = format!("Bearer {}", login());
    let token = own.from_jwt(&header, "orders", Options::new().scope("read")).await.unwrap();
    let claims = own.open(&format!("bearer {token}"), "orders", Options::new().scope("read")).await.unwrap();
    assert_eq!((&claims["sub"], &claims["scope"]), (&json!("login|user-1"), &json!("read")));
    let out = read_out(&own, &own.to_jwt(&token, PARTNER, Options::new()).await.unwrap());
    assert_eq!((&out["sub"], &out["scope"]), (&json!("login|user-1"), &json!("read")));
    assert!(own.jwks().unwrap()["keys"][0]["d"].is_null());
}

#[tokio::test]
async fn a_function_changes_a_token_in_either_direction() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    let every = move |draft: &mut Draft, old: &Claims| {
        log.lock().unwrap().push((draft.becomes(), old["sub"].clone()));
        draft.claims.insert("tenant".into(), "acme".into());
        Ok(())
    };
    let own = builder().change(every).build().unwrap();
    let this = |draft: &mut Draft, _: &Claims| {
        draft.subject = "ana".into();
        draft.scope = vec!["read".into(), "print".into()];
        draft.lifetime = Some(60);
        draft.claims.insert("role".into(), "admin".into());
        Ok(())
    };
    let token = own.from_jwt(&login(), "orders", Options::new().change(&this)).await.unwrap();
    let claims = own.open(&token, "orders", Options::new().scope("read print")).await.unwrap();
    assert_eq!((&claims["sub"], &claims["tenant"], &claims["role"]), (&json!("ana"), &json!("acme"), &json!("admin")));
    assert!(left(&claims) <= 60);
    let role = |draft: &mut Draft, old: &Claims| {
        assert_eq!(draft.audience(), PARTNER);
        draft.claims.insert("role".into(), old["role"].clone());
        Ok(())
    };
    let out = read_out(&own, &own.to_jwt(&token, PARTNER, Options::new().change(&role)).await.unwrap());
    assert_eq!((&out["tenant"], &out["role"]), (&json!("acme"), &json!("admin")));
    let seen = seen.lock().unwrap();
    assert_eq!(*seen, [(Becomes::Cb2, json!("user-1")), (Becomes::Jwt, json!("ana"))]);
}

#[tokio::test]
async fn a_cb2_token_becomes_another_and_never_lives_longer() {
    let own = builder().build().unwrap();
    let claims = json!({ "role": "ops" }).as_object().unwrap().clone();
    let grant = Grant { lifetime: Some(100), claims, ..Grant::new("ben", "web", "orders").scope("read write") };
    let token = own.issue(&grant).unwrap();
    let refund = |draft: &mut Draft, _: &Claims| {
        draft.lifetime = Some(9_999);
        draft.claims.insert("reason".into(), "refund".into());
        Ok(())
    };
    let other = own.change(&token, "billing", Options::new().scope("read").change(&refund)).await.unwrap();
    let claims = own.open(&other, "billing", Options::new()).await.unwrap();
    for (name, value) in [("sub", "ben"), ("scope", "read"), ("role", "ops"), ("reason", "refund")] {
        assert_eq!(claims[name], value);
    }
    assert!(left(&claims) <= 100);
    let cnf = LocalKey::generate().unwrap().to_paserk();
    let tied = own.issue(&Grant { cnf: Some(&cnf), ..Grant::new("ben", "web", "orders") }).unwrap();
    refused(own.change(&tied, "orders", Options::new()).await, Code::InvalidToken, "missing_proof");
}

#[tokio::test]
async fn what_a_change_cannot_do() {
    let own = builder().build().unwrap();
    for name in ["iss", "aud", "exp", "sub", "cnf"] {
        let puts = move |draft: &mut Draft, _: &Claims| {
            draft.claims.insert(name.into(), "x".into());
            Ok(())
        };
        mistake(own.from_jwt(&login(), "orders", Options::new().change(&puts)).await);
    }
    let long = |draft: &mut Draft, _: &Claims| {
        draft.lifetime = Some(u32::MAX);
        Ok(())
    };
    let token = own.from_jwt(&login(), "orders", Options::new().change(&long)).await.unwrap();
    assert!(left(&own.open(&token, "orders", Options::new()).await.unwrap()) <= 600);
    let nobody = |draft: &mut Draft, _: &Claims| {
        draft.subject.clear();
        Ok(())
    };
    mistake(own.to_jwt(&token, PARTNER, Options::new().change(&nobody)).await);
    let blocked = |_: &mut Draft, _: &Claims| Err(Error::Refused { code: Code::InvalidToken, reason: "blocked" });
    refused(own.from_jwt(&login(), "orders", Options::new().change(&blocked)).await, Code::InvalidToken, "blocked");
}

#[tokio::test]
async fn refusals_have_a_status_to_answer_with() {
    let own = builder().build().unwrap();
    let token = own.issue(&Grant::new("ben", "web", "orders").scope("read")).unwrap();
    let status = |result: Result<String, Error>| result.unwrap_err().status();
    let open = async |token: &str, service: &str, options: Options<'_>| {
        own.open(token, service, options).await.map(|_| String::new())
    };
    assert_eq!(status(open(&token, "billing", Options::new()).await), 401);
    assert_eq!(status(open(&token, "orders", Options::new().scope("write")).await), 403);
    assert_eq!(status(open("", "orders", Options::new()).await), 401);
    assert_eq!(status(own.to_jwt(&token, "https://stranger.example", Options::new()).await), 400);
    assert_eq!(status(own.issue(&Grant::new("ben", "web", "payroll"))), 400);
}

#[tokio::test]
async fn the_token_endpoint_goes_both_ways() {
    let via = |draft: &mut Draft, _: &Claims| {
        draft.claims.insert("via".into(), "endpoint".into());
        Ok(())
    };
    let own = builder().change(via).build().unwrap();
    let (access, as_jwt) = ("urn:ietf:params:oauth:token-type:access_token", "urn:ietf:params:oauth:token-type:jwt");
    let token = login();
    let form = [
        ("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange"),
        ("subject_token", token.as_str()),
        ("subject_token_type", access),
        ("audience", "orders"),
    ];
    let answer = own.answer(form, None).await.unwrap();
    let made = answer.body["access_token"].as_str().unwrap();
    assert_eq!(own.open(made, "orders", Options::new()).await.unwrap()["via"], "endpoint");
    let back = [form[0], ("subject_token", made), form[2], ("audience", PARTNER), ("requested_token_type", as_jwt)];
    assert_eq!(own.answer(back, None).await.unwrap().status, 200);
    assert_eq!(own.introspect(made, "orders").await.unwrap()["sub"], "login|user-1");
    assert_eq!(own.introspect(made, "billing").await.unwrap(), json!({ "active": false }));
}

#[tokio::test]
async fn keys_change_and_pairs_publish_their_halves() {
    let text = || SecretKey::generate().unwrap().to_paserk();
    let (old, recent) = (text(), text());
    let token = without_key().key(&old).build().unwrap().issue(&Grant::new("ben", "web", "orders")).unwrap();
    let own = without_key().key(&recent).key(&old).build().unwrap();
    own.open(&token, "orders", Options::new()).await.unwrap();
    assert_eq!(own.public_keys().unwrap()["keys"].as_array().unwrap().len(), 2);
    mistake(without_key().build());
    mistake(without_key().key("secret").build());
    mistake(builder().key(&text()).build());
    mistake(builder().services(Services::default()).build());
    assert!(!format!("{own:?}").contains("kcb2."));
}

#[test]
fn the_providers_have_the_settings_of_the_document() {
    let tenant = "3b2c1d4e-0000-4000-8000-000000000000";
    let realm = || keycloak("https://login.example/realms/main/", "api");
    let all = [google("client", ["read"]), auth0("https://me.eu.auth0.com/", "api"), entra(tenant, "api"), realm()];
    let want = [
        ("https://accounts.google.com", "https://www.googleapis.com/oauth2/v3/certs".to_owned()),
        ("https://me.eu.auth0.com/", "https://me.eu.auth0.com/.well-known/jwks.json".to_owned()),
        (
            &format!("https://login.microsoftonline.com/{tenant}/v2.0"),
            format!("https://login.microsoftonline.com/{tenant}/discovery/v2.0/keys"),
        ),
        (
            "https://login.example/realms/main",
            "https://login.example/realms/main/protocol/openid-connect/certs".to_owned(),
        ),
    ];
    for (one, (name, keys)) in all.iter().zip(want) {
        let KeySet::At(at) = &one.key_set else { panic!("{one:?}") };
        assert_eq!((one.issuer.as_str(), at), (name, &keys));
    }
    JwtVerifier::new(all).unwrap();
    let second = || keycloak("https://b.example/realms/x", "api");
    mistake(JwtVerifier::new([realm(), second()]));
    JwtVerifier::new([realm(), second().name("staff")]).unwrap();
}
