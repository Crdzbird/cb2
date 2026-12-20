//! The programs of README.md, so that the compiler reads them too. A test
//! looks for every line of the README in here.

use std::sync::Arc;

use cb2::Claims;
use cb2::LocalKey;
use cb2::Rules;
use cb2_oauth::{AccessTokens, Algorithm, Exchange, JwtIssuer, JwtVerifier, KeySet, Keys};
use cb2_oauth::{
    Ask, Draft, EncodingKey, Error, Expect, Grant, HandOut, Issued, JwtChecks, Service, Services, Signing, SigningKey,
    TokenEndpoint, introspect,
};
use cb2_oauth::{Bridge, Options, providers};

type Fails = Box<dyn std::error::Error>;

async fn set_up(jwt: &str, authorization: &str) -> Result<(Bridge, String), Fails> {
    let bridge = Bridge::builder("https://me.example")
        .key(&std::env::var("CB2_KEY")?)
        .trust(providers::keycloak("https://login.example/realms/main", "my-api"))
        .services(["orders", "billing"])
        .build()?;

    let token = bridge.from_jwt(jwt, "orders", Options::new()).await?;
    let claims = bridge.open(authorization, "orders", Options::new()).await?;
    println!("{}", claims["sub"]);
    Ok((bridge, token))
}

fn user_id_of(email: &serde_json::Value) -> String {
    email.to_string()
}

async fn change(bridge: &Bridge, jwt: &str) -> Result<String, Fails> {
    let mine = |draft: &mut Draft, old: &Claims| {
        draft.subject = user_id_of(&old["email"]);
        draft.scope = vec!["read".into()];
        draft.claims.insert("role".into(), "admin".into());
        Ok(())
    };
    let token = bridge.from_jwt(jwt, "orders", Options::new().change(&mine)).await?;
    Ok(token)
}

async fn partner(token: &str, pem: &[u8]) -> Result<String, Fails> {
    let key = EncodingKey::from_ec_pem(pem)?;
    let bridge = Bridge::builder("https://me.example")
        .key(&std::env::var("CB2_KEY")?)
        .services(["orders"])
        .partners(
            ["https://partner.example"],
            SigningKey { key, key_id: "2026-12".into(), algorithm: Algorithm::ES256 },
        )
        .build()?;
    let jwt = bridge.to_jwt(token, "https://partner.example", Options::new()).await?;
    Ok(jwt)
}

async fn way_1(jwt: &str) -> Result<Issued, Box<dyn std::error::Error>> {
    let keys = KeySet::At("https://login.example/realms/main/protocol/openid-connect/certs".into());
    let provider =
        JwtIssuer::new("https://login.example/realms/main", "my-api", [Algorithm::RS256], keys).token_type("JWT");

    let key = LocalKey::from_paserk(&std::env::var("CB2_KEY")?)?;
    let tokens = Arc::new(AccessTokens::new("https://me.example", Keys::shared([key])?)?);
    let exchange = Exchange::new(JwtVerifier::new([provider])?, Arc::clone(&tokens), ["orders", "billing"])?;

    let issued = exchange.exchange(jwt, "orders").await?;
    let token = &issued.token;
    let claims = tokens.verify(token, Expect::audience("orders").scope("read")).await?;
    println!("{}", claims["sub"]);
    Ok(issued)
}

async fn google(tokens: Arc<AccessTokens>, id_token: &str, nonce: &str) -> Result<Issued, Error> {
    let google = JwtIssuer::new(
        "https://accounts.google.com",
        "1234.apps.googleusercontent.com",
        [Algorithm::RS256],
        KeySet::At("https://www.googleapis.com/oauth2/v3/certs".into()),
    )
    .id_tokens(["read"]);
    let sign_in = Exchange::new(JwtVerifier::new([google])?, tokens, ["orders"])?;

    let checks = JwtChecks { nonce: Some(nonce), ..JwtChecks::default() };
    let session = sign_in.exchange(id_token, Ask { audience: "orders", scope: None, checks }).await?;
    Ok(session)
}

async fn way_2() -> Result<(), Error> {
    let tokens = AccessTokens::new("https://me.example", Keys::at("https://me.example/cb2-keys")?)?;
    let issued = tokens.issue(&Grant::new("user-1", "web", "orders").scope("read"))?;
    let token = &issued.token;
    let answer = introspect(&tokens, token, "orders").await?;
    println!("{answer}");
    Ok(())
}

async fn way_3(
    tokens: Arc<AccessTokens>,
    key: EncodingKey,
    cb2_token: &str,
    exchange: &Exchange,
    form: &[(String, String)],
) -> Result<String, Error> {
    let signing =
        Signing { issuer: "https://me.example".into(), key, key_id: "2026-12".into(), algorithm: Algorithm::ES256 };
    let partner = Service { scopes: Some(vec!["read".into()]), lifetime: Some(120) };
    let services = Services::default().with("https://partner.example", partner);
    let hand_out = HandOut::new(tokens, ["orders"], signing, services)?;

    let jwt = hand_out.exchange(cb2_token, "https://partner.example", None, Rules::default()).await?.token;

    let endpoint = TokenEndpoint { exchange: Some(exchange), hand_out: Some(&hand_out), nonce: None };
    let answer = endpoint.answer(form.iter().map(|(name, value)| (name.as_str(), value.as_str()))).await?;
    if let Some(refusal) = &answer.refusal {
        eprintln!("exchange refused: {refusal}");
    }
    Ok(jwt)
}

fn main() {
    let _ = (set_up, change, partner, way_1, google, way_2, way_3);
    println!("this program is here to be compiled");
}
