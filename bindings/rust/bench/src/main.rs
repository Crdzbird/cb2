//! cb2 against the JWT and PASETO crates Rust programs use most, on the same
//! claims. Every check is a whole one: key, end, issuer and audience.
//!
//! usage: cargo run --release [-- --smoke]

use std::hint::black_box;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair};
use cb2::compact::{self, ClaimTable};
use cb2::{LocalKey, Rules, SecretKey, token};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, encode};
use pasetors::claims::{Claims as PasetoClaims, ClaimsValidationRules};
use pasetors::keys::{AsymmetricKeyPair, Generate, SymmetricKey};
use pasetors::token::UntrustedToken;
use pasetors::{Local, Public, local, public, version4::V4};
use serde::{Deserialize, Serialize};

const ISSUER: &str = "https://issuer.example";
const ID: &str = "4f1c2a9e-7b1d-4c55-9d0e-2a6b8c3f1e77";
const FROM: &str = "2026-01-01T00:00:00Z";
const UNTIL: &str = "2099-01-01T00:00:00Z";

#[derive(Deserialize, Serialize)]
struct Timed<T> {
    iss: String,
    sub: String,
    aud: String,
    exp: T,
    iat: T,
    jti: String,
    role: String,
}

fn claims<T>(exp: T, iat: T) -> Timed<T> {
    let text = str::to_owned;
    Timed { iss: text(ISSUER), sub: text("user-1"), aud: text("api"), exp, iat, jti: text(ID), role: text("admin") }
}

struct Bench {
    round: Duration,
    rounds: usize,
}

impl Bench {
    /// The median microseconds of one call.
    fn time<T>(&self, mut call: impl FnMut() -> T) -> f64 {
        let mut calls = 1_u32;
        let mut run = |calls: u32| {
            let start = Instant::now();
            for _ in 0..calls {
                black_box(call());
            }
            start.elapsed()
        };
        while run(calls) < self.round {
            calls *= 2;
        }
        let mut times: Vec<f64> = (0..self.rounds).map(|_| run(calls).as_secs_f64() * 1e6 / f64::from(calls)).collect();
        times.sort_by(f64::total_cmp);
        times[self.rounds / 2]
    }

    fn row<T, U>(&self, name: &str, token: &str, issue: impl FnMut() -> T, check: impl FnMut() -> U) {
        println!("| {name} | {:.2} | {:.2} | {} |", self.time(issue), self.time(check), token.len());
    }
}

fn cb2_rows(bench: &Bench) {
    let (key, pair) = (LocalKey::generate().unwrap(), SecretKey::generate().unwrap());
    let public = pair.public_key().unwrap();
    let table = ClaimTable::new(&[ISSUER, "api"]).unwrap();
    let claims = claims(UNTIL.to_owned(), FROM.to_owned());
    let rules = Rules::new(ISSUER, "api");
    type Read = Timed<String>;

    let token = token::seal(&key, &claims, b"").unwrap();
    bench.row(
        "cb2.local",
        &token,
        || token::seal(&key, &claims, b"").unwrap(),
        || token::open::<Read>(&token, &key, &rules, b"").unwrap(),
    );
    for (name, table) in [("cb3.local, compact", None), ("cb3.local, claim table", Some(&table))] {
        let token = compact::seal(&key, &claims, b"", table).unwrap();
        bench.row(
            name,
            &token,
            || compact::seal(&key, &claims, b"", table).unwrap(),
            || compact::open::<Read>(&token, &key, &rules, b"", table).unwrap(),
        );
    }
    let token = token::sign(&pair, &claims, b"").unwrap();
    bench.row(
        "cb2.public",
        &token,
        || token::sign(&pair, &claims, b"").unwrap(),
        || token::verify::<Read>(&token, &public, &rules, b"").unwrap(),
    );
}

fn jwt_rows(bench: &Bench) {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    let claims = claims(now + 86_400, now);
    let random = SystemRandom::new();
    let ed = Ed25519KeyPair::generate_pkcs8(&random).unwrap();
    let ec = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &random).unwrap();
    let ed_public = Ed25519KeyPair::from_pkcs8(ed.as_ref()).unwrap();
    let ec_public = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, ec.as_ref()).unwrap();
    let keys = [
        (
            "JWT HS256",
            Algorithm::HS256,
            EncodingKey::from_secret(&[7; 32]).unwrap(),
            DecodingKey::from_secret(&[7; 32]).unwrap(),
        ),
        (
            "JWT EdDSA",
            Algorithm::EdDSA,
            EncodingKey::from_ed_der(ed.as_ref()),
            DecodingKey::from_ed_der(ed_public.public_key().as_ref()),
        ),
        (
            "JWT ES256",
            Algorithm::ES256,
            EncodingKey::from_ec_der(ec.as_ref()),
            DecodingKey::from_ec_der(ec_public.public_key().as_ref()),
        ),
    ];
    for (name, algorithm, issuing, checking) in keys {
        let header = Header::new(algorithm);
        let mut validation = Validation::new(algorithm);
        validation.set_issuer(&[ISSUER]);
        validation.set_audience(&["api"]);
        let token = encode(&header, &claims, &issuing).unwrap();
        bench.row(
            name,
            &token,
            || encode(&header, &claims, &issuing).unwrap(),
            || decode::<Timed<u64>>(&token, &checking, &validation).unwrap(),
        );
    }
}

fn paseto_rows(bench: &Bench) {
    let claims = || {
        let mut claims = PasetoClaims::new().unwrap();
        claims.issuer(ISSUER).unwrap();
        claims.subject("user-1").unwrap();
        claims.audience("api").unwrap();
        claims.expiration(UNTIL).unwrap();
        claims.issued_at(FROM).unwrap();
        claims.not_before(FROM).unwrap();
        claims.token_identifier(ID).unwrap();
        claims.add_additional("role", "admin").unwrap();
        claims
    };
    let mut rules = ClaimsValidationRules::new();
    rules.validate_issuer_with(ISSUER);
    rules.validate_audience_with("api");

    let key = SymmetricKey::<V4>::generate().unwrap();
    let token = local::encrypt(&key, &claims(), None, None).unwrap();
    bench.row(
        "PASETO v4.local",
        &token,
        || local::encrypt(&key, &claims(), None, None).unwrap(),
        || {
            let untrusted = UntrustedToken::<Local, V4>::try_from(&token).unwrap();
            local::decrypt(&key, &untrusted, &rules, None, None).unwrap()
        },
    );
    let pair = AsymmetricKeyPair::<V4>::generate().unwrap();
    let token = public::sign(&pair.secret, &claims(), None, None).unwrap();
    bench.row(
        "PASETO v4.public",
        &token,
        || public::sign(&pair.secret, &claims(), None, None).unwrap(),
        || {
            let untrusted = UntrustedToken::<Public, V4>::try_from(&token).unwrap();
            public::verify(&pair.public, &untrusted, &rules, None, None).unwrap()
        },
    );
}

fn main() {
    let smoke = std::env::args().any(|argument| argument == "--smoke");
    let (round, rounds) = if smoke { (Duration::from_micros(10), 1) } else { (Duration::from_millis(5), 101) };
    let bench = Bench { round, rounds };
    println!("| token | issue (us) | check (us) | characters |\n|---|--:|--:|--:|");
    cb2_rows(&bench);
    jwt_rows(&bench);
    paseto_rows(&bench);
}
