mod bridge;
mod cases;
mod keycloak;
mod server;
mod ways;

use std::sync::{Arc, LazyLock};

use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::rsa::{KeyPair, KeySize};
use aws_lc_rs::signature::KeyPair as _;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use cb2::LocalKey;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use serde_json::{Value, json};

use crate::{AccessTokens, Code, Error, JwtIssuer, KeySet, Keys};

const LOGIN: &str = "https://login.example";
const ME: &str = "https://me.example";
const PARTNER: &str = "https://partner.example";

static PAIR: LazyLock<KeyPair> = LazyLock::new(|| KeyPair::generate(KeySize::Rsa2048).unwrap());

fn private() -> EncodingKey {
    EncodingKey::from_rsa_der(KeyPair::as_der(&PAIR).map(|der| rsa_key(der.as_ref())).unwrap().as_slice())
}

/// The PKCS#1 key inside a PKCS#8 one, which is what jsonwebtoken reads.
fn rsa_key(pkcs8: &[u8]) -> Vec<u8> {
    let start = pkcs8.windows(4).skip(4).position(|bytes| bytes[..2] == [0x30, 0x82]).unwrap() + 4;
    pkcs8[start..].to_vec()
}

fn key_set() -> Value {
    let public = PAIR.public_key();
    let text = |bytes: &[u8]| URL_SAFE_NO_PAD.encode(bytes);
    let (n, e) = (public.modulus(), public.exponent());
    let (n, e) = (text(n.big_endian_without_leading_zero()), text(e.big_endian_without_leading_zero()));
    json!({ "keys": [{ "kty": "RSA", "kid": "1", "alg": "RS256", "n": n, "e": e }] })
}

fn jwt(kid: &str, change: &Value) -> String {
    let mut claims = json!({
        "iss": LOGIN, "aud": "me", "sub": "user-1", "client_id": "web", "scope": "read write",
        "exp": jiff::Timestamp::now().as_second() + 600,
    });
    for (name, value) in change.as_object().unwrap() {
        claims[name] = value.clone();
    }
    let mut header = Header::new(Algorithm::RS256);
    (header.typ, header.kid) = (Some("at+jwt".into()), Some(kid.into()));
    encode(&header, &claims, &private()).unwrap()
}

fn issuer() -> JwtIssuer {
    JwtIssuer::new(LOGIN, "me", [Algorithm::RS256], KeySet::Here(key_set()))
}

fn own() -> Arc<AccessTokens> {
    let keys = Keys::shared([LocalKey::generate().unwrap()]).unwrap();
    Arc::new(AccessTokens::new(ME, keys).unwrap())
}

#[track_caller]
fn refused<T: std::fmt::Debug>(result: Result<T, Error>, code: Code, reason: &str) {
    assert_eq!(
        result.unwrap_err().refusal(),
        Some((code, reason)).map(|(code, reason)| (code, &*reason.to_owned().leak()))
    );
}

#[track_caller]
fn mistake<T: std::fmt::Debug>(result: Result<T, Error>) {
    assert_eq!(result.unwrap_err().refusal(), None);
}

#[test]
fn the_readme_is_what_the_compiler_reads() {
    let flat = |text: &str| text.replace(',', "").split_whitespace().collect::<String>();
    let example = flat(include_str!("../../examples/readme.rs"));
    let programs =
        include_str!("../../README.md").split("```rust\n").skip(1).filter_map(|rest| rest.split("```").next());
    for line in programs.flat_map(str::lines) {
        assert!(example.contains(&flat(line)), "{line}");
    }
}
