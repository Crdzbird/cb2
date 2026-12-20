//! Issues and checks tokens of every kind. `cargo run --example token_tour`

use std::collections::HashSet;
use std::sync::Mutex;

use cb2::holder::Proof;
use cb2::{LocalKey, Request, Rules, SecretKey, token};
use serde::{Deserialize, Serialize};
use serde_json::json;

const ISSUER: &str = "https://issuer.example";

#[derive(Debug, Deserialize, Serialize)]
struct Session {
    iss: String,
    aud: String,
    sub: String,
    jti: String,
    exp: String,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let key = LocalKey::generate()?;
    let session = Session {
        iss: ISSUER.into(),
        aud: "api".into(),
        sub: "user-1".into(),
        jti: "id-1".into(),
        exp: "2099-01-01T00:00:00Z".into(),
    };

    let token = token::seal(&key, &session, b"")?;
    println!("cb2.local token: {} characters", token.len());

    let seen = Mutex::new(HashSet::new());
    let rules = Rules::new(ISSUER, "api").replay(|jti| seen.lock().is_ok_and(|mut seen| seen.insert(jti.to_owned())));
    let opened: Session = token::open(&token, &key, &rules, b"")?;
    println!("opened:          {} may use {}", opened.sub, opened.aud);
    let again = token::open::<Session>(&token, &key, &rules, b"").unwrap_err();
    println!("opened again:    refused, {}", again.name());

    let pair = SecretKey::generate()?;
    let signed = token::sign(&pair, &session, b"")?;
    let verified: Session = token::verify(&signed, &pair.public_key()?, &Rules::new(ISSUER, "api"), b"")?;
    println!("cb2.public token: {} characters, about {}", signed.len(), verified.sub);

    let proof_key = LocalKey::generate()?;
    let bound = json!({
        "iss": ISSUER, "aud": "api", "sub": "user-1", "exp": "2099-01-01T00:00:00Z",
        "cnf": proof_key.to_paserk().as_str(),
    });
    let bound = token::seal(&key, &bound, b"")?;
    let request = Request::new("GET", "https://api.example/v1/me");
    let proof = Proof::new(request, &bound, "proof-1").with_local_key(&proof_key)?;
    let stolen = token::open::<Session>(&bound, &key, &Rules::new(ISSUER, "api"), b"").unwrap_err();
    println!("a stolen token:  refused, {}", stolen.name());
    let rules = Rules::new(ISSUER, "api").proof(&proof, request).proof_replay(|_| true);
    let claims: cb2::Claims = token::open(&bound, &key, &rules, b"")?;
    println!("with its proof:  {}", claims["sub"]);
    Ok(())
}
