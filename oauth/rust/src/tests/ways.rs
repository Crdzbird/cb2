use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use cb2::{LocalKey, Rules, SecretKey, holder::Proof};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Validation, decode};
use serde_json::{Value, json};

use super::server::Server;
use super::{LOGIN, ME, PARTNER, issuer, jwt, key_set, mistake, own, private, refused};
use crate::{
    AccessTokens, Ask, Code, Exchange, Expect, Grant, HandOut, JwtChecks, JwtIssuer, JwtVerifier, KeySet, Keys,
    Service, Services, Signing, TokenEndpoint, key_list,
};

fn at(server: &Server) -> JwtVerifier {
    JwtVerifier::new([JwtIssuer::new(LOGIN, "me", [Algorithm::RS256], KeySet::At(server.address.clone()))]).unwrap()
}

fn signing() -> Signing {
    Signing { issuer: ME.into(), key: private(), key_id: "1".into(), algorithm: Algorithm::RS256 }
}

#[tokio::test]
async fn made_up_key_names_do_not_fetch_the_list_again() {
    let server = Server::start(&key_set()).await;
    let verifier = at(&server);
    verifier.verify(&jwt("1", &json!({})), JwtChecks::default()).await.unwrap();
    for at in 0..5 {
        let found = verifier.verify(&jwt(&format!("made-up-{at}"), &json!({})), JwtChecks::default()).await;
        refused(found, Code::InvalidToken, "signature");
    }
    assert_eq!(server.hits(), 1);
}

#[tokio::test]
async fn a_provider_that_is_down_is_no_fault_of_the_token() {
    let server = Server::start(&key_set()).await;
    let token = jwt("1", &json!({}));
    for status in [500, 302] {
        server.status.store(status, Ordering::Relaxed);
        refused(at(&server).verify(&token, JwtChecks::default()).await, Code::TemporarilyUnavailable, "keys");
    }
    server.status.store(200, Ordering::Relaxed);
    for body in [json!([]), json!({ "keys": "none" }), json!({ "keys": [], "more": "x".repeat(1_000_000) })] {
        server.say(&body);
        refused(at(&server).verify(&token, JwtChecks::default()).await, Code::TemporarilyUnavailable, "keys");
    }
}

#[test]
fn what_is_unsafe_is_refused_at_the_start() {
    let with = |algorithms: &[Algorithm], audience: &str, keys: KeySet| {
        JwtVerifier::new([JwtIssuer::new(LOGIN, audience, algorithms.to_vec(), keys)])
    };
    let here = || KeySet::Here(key_set());
    mistake(with(&[Algorithm::HS256], "me", here()));
    mistake(with(&[], "me", here()));
    mistake(with(&[Algorithm::RS256], "", here()));
    for address in ["http://login.example/jwks", "file:///etc/passwd", "http://localhost.example/", "nothing"] {
        mistake(with(&[Algorithm::RS256], "me", KeySet::At(address.into())));
    }
    mistake(JwtVerifier::new([issuer().clients(["phone"])]));
    mistake(JwtVerifier::new([issuer(), JwtIssuer::new("https://other.example", "me", [Algorithm::RS256], here())]));
    mistake(JwtVerifier::new([]));
    mistake(Keys::shared([]));
    mistake(Keys::signing([]));
    let secret = Signing { key: EncodingKey::from_secret(&[7; 32]).unwrap(), algorithm: Algorithm::HS256, ..signing() };
    mistake(HandOut::new(own(), ["orders"], secret, [PARTNER]));
    mistake(Exchange::new(JwtVerifier::new([issuer()]).unwrap(), own(), []));
}

#[tokio::test]
async fn a_token_tied_to_a_client_needs_the_word_of_the_caller() {
    let exchange = Exchange::new(JwtVerifier::new([issuer()]).unwrap(), own(), ["orders"]).unwrap();
    let tied = jwt("1", &json!({ "cnf": { "jkt": "x" } }));
    refused(exchange.exchange(&tied, "orders").await, Code::InvalidToken, "sender_constrained");
    let checks = JwtChecks { proof_checked: true, ..JwtChecks::default() };
    exchange.exchange(&tied, Ask { checks, .."orders".into() }).await.unwrap();
}

#[tokio::test]
async fn services_follow_a_change_of_keys() {
    let pairs = [SecretKey::generate().unwrap(), SecretKey::generate().unwrap()];
    let copy = |pair: &SecretKey| SecretKey::from_paserk(&pair.to_paserk()).unwrap();
    let [first, second] = &pairs;
    let server = Server::start(&key_list([first]).unwrap()).await;
    let service = AccessTokens::new(ME, Keys::at(&server.address).unwrap()).unwrap();
    let grant = Grant::new("u", "web", "orders");
    let issue = |keys: Vec<SecretKey>| {
        AccessTokens::new(ME, Keys::signing(keys).unwrap()).unwrap().issue(&grant).unwrap().token
    };
    let old = issue(vec![copy(first)]);
    let recent = issue(vec![copy(second), copy(first)]);
    service.verify(&old, "orders").await.unwrap();
    refused(service.verify(&recent, "orders").await, Code::InvalidToken, "invalid");
    assert_eq!(server.hits(), 1);
    server.say(&key_list([second, first]).unwrap());
    service.keys().age(Duration::from_secs(31)).await;
    for token in [&recent, &old] {
        service.verify(token, "orders").await.unwrap();
    }
    assert_eq!(server.hits(), 2);
    mistake(service.issue(&grant));
}

#[tokio::test]
async fn hand_out() {
    let tokens = own();
    let services = Services::default().with(PARTNER, Service { scopes: Some(vec!["read".into()]), lifetime: None });
    let way = HandOut::new(Arc::clone(&tokens), ["orders"], signing(), services).unwrap();
    let grant = Grant { lifetime: Some(100), ..Grant::new("u", "web", "orders").scope("read write") };
    let token = tokens.issue(&grant).unwrap().token;
    let made = way.exchange(&token, PARTNER, None, Rules::default()).await.unwrap();
    let key = key_set()["keys"][0].clone();
    let key = DecodingKey::from_rsa_components(key["n"].as_str().unwrap(), key["e"].as_str().unwrap()).unwrap();
    let mut rules = Validation::new(Algorithm::RS256);
    rules.set_audience(&[PARTNER]);
    rules.set_issuer(&[ME]);
    let read = decode::<Value>(&made.token, &key, &rules).unwrap();
    assert_eq!((read.header.typ.as_deref(), read.header.kid.as_deref()), (Some("at+jwt"), Some("1")));
    assert_eq!(
        (&read.claims["sub"], &read.claims["client_id"], &read.claims["scope"]),
        (&json!("u"), &json!("web"), &json!("read"))
    );
    assert!(made.expires_in <= 100 && made.scope == "read");
    let elsewhere = tokens.issue(&Grant::new("u", "web", "billing")).unwrap().token;
    let found = way.exchange(&elsewhere, PARTNER, None, Rules::default()).await;
    refused(found, Code::InvalidToken, "audience_mismatch");
    refused(way.exchange(&token, "https://x.example", None, Rules::default()).await, Code::InvalidTarget, "audience");
}

#[tokio::test]
async fn token_endpoint() {
    let tokens = own();
    let exchange = Exchange::new(JwtVerifier::new([issuer()]).unwrap(), Arc::clone(&tokens), ["orders"]).unwrap();
    let hand_out = HandOut::new(tokens, ["orders"], signing(), [PARTNER]).unwrap();
    let endpoint = TokenEndpoint { exchange: Some(&exchange), hand_out: Some(&hand_out), nonce: None };
    let kind = |name: &str| format!("urn:ietf:params:oauth:token-type:{name}");
    let (jwt_kind, access_kind, token) = (kind("jwt"), kind("access_token"), jwt("1", &json!({})));
    let form = [
        ("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange"),
        ("subject_token", &token),
        ("subject_token_type", &jwt_kind),
        ("audience", "orders"),
        ("scope", "read"),
    ];
    let answer = endpoint.answer(form).await.unwrap();
    assert_eq!((answer.status, &answer.body["scope"]), (200, &json!("read")));
    let mut back = form;
    back[1].1 = answer.body["access_token"].as_str().unwrap();
    (back[2].1, back[3].1) = (&access_kind, PARTNER);
    let out = endpoint.answer(back.into_iter().chain([("requested_token_type", jwt_kind.as_str())])).await.unwrap();
    assert!(out.body["access_token"].as_str().unwrap().starts_with("eyJ"));

    for (name, value, error) in [
        ("subject_token", "nonsense", "invalid_grant"),
        ("subject_token_type", &kind("id_token"), "invalid_grant"),
        ("audience", "billing", "invalid_target"),
        ("scope", "admin", "invalid_scope"),
        ("grant_type", "password", "invalid_request"),
        ("actor_token", "x", "invalid_request"),
        ("resource", "orders", "invalid_request"),
        ("requested_token_type", &kind("refresh_token"), "invalid_request"),
    ] {
        let changed = form.into_iter().filter(|(given, _)| *given != name).chain([(name, value)]);
        let answer = endpoint.answer(changed).await.unwrap();
        assert_eq!((answer.status, &answer.body), (400, &json!({ "error": error })), "{name}={value}");
    }
    let twice = endpoint.answer(form.into_iter().chain([("scope", "admin")])).await.unwrap();
    assert_eq!(twice.body["error"], "invalid_request");
    let only_out = TokenEndpoint { exchange: None, ..endpoint };
    assert_eq!(only_out.answer(form).await.unwrap().body["error"], "invalid_request");
}

#[tokio::test]
async fn claims_and_rules_of_your_own_cannot_replace_those_of_the_token() {
    let tokens = own();
    let grant = Grant::new("u", "web", "billing").scope("read");
    let token = tokens.issue(&grant).unwrap().token;
    let loose = Expect::audience("orders").rules(Rules::default().any_audience().any_issuer().now(0));
    refused(tokens.verify(&token, loose).await, Code::InvalidToken, "audience_mismatch");
    let more = tokens.verify(&token, Expect::audience("billing").scope("write")).await;
    refused(more, Code::InsufficientScope, "scope");
    mistake(tokens.verify(&token, Expect::any_of([])).await);
    let claims = json!({ "sub": "admin" }).as_object().unwrap().clone();
    mistake(tokens.issue(&Grant { claims, ..grant }));
    let past = Grant { not_after: Some(1), ..Grant::new("u", "web", "billing") };
    refused(tokens.issue(&past), Code::InvalidToken, "expired");
}

#[tokio::test]
async fn a_tied_access_token_opens_with_its_proof() {
    let tokens = own();
    let key = LocalKey::generate().unwrap();
    let cnf = key.to_paserk();
    let token = tokens.issue(&Grant { cnf: Some(&cnf), ..Grant::new("u", "web", "orders") }).unwrap().token;
    refused(tokens.verify(&token, "orders").await, Code::InvalidToken, "missing_proof");
    let request = cb2::Request::new("GET", "https://orders.example/1");
    let proof = Proof::new(request, &token, "p-1").with_local_key(&key).unwrap();
    let rules = Rules::default().proof(&proof, request).proof_replay(|_| true);
    tokens.verify(&token, Expect::audience("orders").rules(rules)).await.unwrap();
}

#[test]
fn tokens_and_keys_stay_out_of_debug_output() {
    let made = own().issue(&Grant::new("u", "web", "orders")).unwrap();
    assert!(!format!("{made:?}").contains(&made.token));
    assert!(!format!("{:?}", own()).contains("kcb2."));
}

/// A server may spawn the work of a request on any thread.
#[test]
fn futures_can_be_sent() {
    fn send<T: Send>(_: T) {}
    let tokens = own();
    send(tokens.verify("", "orders"));
    let exchange = Exchange::new(JwtVerifier::new([issuer()]).unwrap(), tokens, ["orders"]).unwrap();
    send(exchange.exchange("", "orders"));
}
