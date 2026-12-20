//! The three ways of cb2-oauth, one after the other. Run it with:
//! `cargo run --example three_ways`

mod provider;

use std::fmt::Debug;
use std::sync::Arc;

use cb2::{Claims, LocalKey, Rules};
use cb2_oauth::{
    AccessTokens, Algorithm, Ask, Error, Exchange, Expect, Grant, HandOut, JwtIssuer, JwtVerifier, KeySet, Keys,
    Signing, TokenEndpoint, introspect,
};
use provider::{LoginProvider, new_pair, read_jwt};

fn say(kind: &str, claims: &Claims) -> String {
    let text = |name: &str| claims[name].as_str().unwrap_or_default();
    format!("{kind} from {}: {}, for {}, may {}", text("iss"), text("sub"), text("aud"), text("scope"))
}

fn refusal<T: Debug>(result: Result<T, Error>) -> String {
    let refused = result.err().and_then(|error| error.refusal());
    refused.map_or("accepted".into(), |(_, reason)| format!("refused, {reason}"))
}

#[tokio::main]
async fn main() -> Result<(), Error> {
    let provider = LoginProvider::new();

    println!("Way 1: the JWT of a login provider becomes a cb2 token of yours");
    let tokens = Arc::new(AccessTokens::new("https://me.example", Keys::shared([LocalKey::generate()?])?)?);
    let keys = KeySet::Here(provider.keys.clone());
    let login = JwtIssuer::new("https://login.example", "my-api", [Algorithm::ES256], keys);
    let exchange = Exchange::new(JwtVerifier::new([login])?, Arc::clone(&tokens), ["orders", "billing"])?;

    let jwt = provider.sign_in("ana");
    let ask = Ask { scope: Some("read"), .."orders".into() };
    let ana = exchange.exchange(&jwt, ask).await?;
    let opened = tokens.verify(&ana.token, Expect::audience("orders").scope("read")).await?;
    println!("  in:  {}", say("JWT", &read_jwt(&jwt)));
    println!("  out: {}", say("cb2", &opened));
    println!("  orders opens it:  welcome {}", opened["sub"].as_str().unwrap_or_default());
    println!("  billing opens it: {}", refusal(tokens.verify(&ana.token, "billing").await));
    let forged = LoginProvider::new().sign_in("ana");
    println!("  a forged JWT:     {}", refusal(exchange.exchange(&forged, "orders").await));

    println!("\nWay 2: your own login server issues cb2");
    let ben = tokens.issue(&Grant::new("ben", "web", "orders").scope("read"))?;
    println!("  out: {}", say("cb2", &tokens.verify(&ben.token, "orders").await?));
    let answer = introspect(&tokens, &ben.token, "orders").await?;
    if answer["active"] == true {
        let text = |name: &str| answer[name].as_str().unwrap_or_default();
        println!("  orders asks about it:  active, {} may {}", text("sub"), text("scope"));
    }
    let answer = introspect(&tokens, &ben.token, "billing").await?;
    if answer["active"] == false {
        println!("  billing asks about it: not active");
    }

    println!("\nWay 3: a cb2 token becomes a JWT for an outside service");
    let (_, key) = new_pair();
    let signing =
        Signing { issuer: "https://me.example".into(), key, key_id: "me-1".into(), algorithm: Algorithm::ES256 };
    let hand_out = HandOut::new(tokens, ["orders"], signing, ["https://partner.example"])?;
    let out = hand_out.exchange(&ana.token, "https://partner.example", None, Rules::default()).await?;
    println!("  in:  {}", say("cb2", &opened));
    println!("  out: {}", say("JWT", &read_jwt(&out.token)));

    println!("\nWay 1 as a request to a token endpoint");
    let endpoint = TokenEndpoint { exchange: Some(&exchange), ..TokenEndpoint::default() };
    let form = |audience: &'static str| {
        [
            ("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange"),
            ("subject_token", jwt.as_str()),
            ("subject_token_type", "urn:ietf:params:oauth:token-type:access_token"),
            ("audience", audience),
        ]
    };
    let good = endpoint.answer(form("orders")).await?;
    let bad = endpoint.answer(form("payroll")).await?;
    let text = |value: &serde_json::Value| value.as_str().unwrap_or_default().to_owned();
    let token = text(&good.body["access_token"]);
    println!("  for orders:  {}, {} {}", good.status, text(&good.body["token_type"]), &token[..9]);
    println!("  for payroll: {}, {}", bad.status, text(&bad.body["error"]));
    Ok(())
}
