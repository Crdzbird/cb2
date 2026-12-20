//! Tokens in both directions, and changed on the way. Run it with:
//! `cargo run --example bridge`

mod provider;

use std::fmt::Debug;

use cb2::{Claims, LocalKey};
use cb2_oauth::{Algorithm, Bridge, Draft, Error, Grant, JwtIssuer, KeySet, Options, SigningKey};
use provider::{LoginProvider, new_pair, read_jwt};

const PARTNER: &str = "https://partner.example";

fn say(kind: &str, claims: &Claims) {
    let text = |name: &str| claims.get(name).and_then(|value| value.as_str()).unwrap_or_default();
    let role = claims.get("role").map(|_| format!(", role {}", text("role"))).unwrap_or_default();
    println!("  {kind} from {}: {}, for {}, may {}{role}", text("iss"), text("sub"), text("aud"), text("scope"));
}

fn refusal<T: Debug>(result: Result<T, Error>) -> String {
    let refused = result.err().and_then(|error| error.refusal());
    refused.map_or("accepted".into(), |(_, reason)| format!("refused, {reason}"))
}

/// Once, when your server starts. A real provider is one line:
/// `providers::keycloak("https://login.example/realms/main", "my-api")`.
fn new_bridge(provider: &LoginProvider) -> Result<Bridge, Error> {
    let keys = KeySet::Here(provider.keys.clone());
    let login = JwtIssuer::new("https://login.example", "my-api", [Algorithm::ES256], keys).name("login");
    let signing = SigningKey { key: new_pair().1, key_id: "me-1".into(), algorithm: Algorithm::ES256 };
    Bridge::builder("https://me.example")
        .key(&LocalKey::generate()?.to_paserk())
        .trust(login)
        .services(["orders", "billing"])
        .partners([PARTNER], signing)
        .build()
}

#[tokio::main]
async fn main() -> Result<(), Error> {
    let provider = LoginProvider::new();
    let bridge = new_bridge(&provider)?;
    let usual = Options::new;

    println!("The JWT of a login provider becomes a cb2 token of yours");
    let jwt = provider.sign_in("ana");
    let token = bridge.from_jwt(&jwt, "orders", Options::new().scope("read")).await?;
    say("in:  JWT", &read_jwt(&jwt));
    say("out: cb2", &bridge.open(&token, "orders", usual()).await?);
    println!("  billing opens it: {}", refusal(bridge.open(&token, "billing", usual()).await));
    let forged = LoginProvider::new().sign_in("ana");
    println!("  a forged JWT:     {}", refusal(bridge.from_jwt(&forged, "orders", usual()).await));

    println!("\nThe same, changed on the way");
    let promote = |draft: &mut Draft, _: &Claims| {
        draft.subject = "user-1".into();
        draft.scope = vec!["read".into(), "print".into()];
        draft.claims.insert("role".into(), "admin".into());
        Ok(())
    };
    let changed = bridge.from_jwt(&jwt, "orders", Options::new().change(&promote)).await?;
    say("out: cb2", &bridge.open(&changed, "orders", usual()).await?);

    println!("\nA cb2 token becomes a JWT for a partner, changed on the way");
    let for_partner = |draft: &mut Draft, old: &Claims| {
        let role = if old["role"] == "admin" { "buyer" } else { "guest" };
        draft.claims.insert("role".into(), role.into());
        Ok(())
    };
    let out = bridge.to_jwt(&changed, PARTNER, Options::new().scope("read").change(&for_partner)).await?;
    say("out: JWT", &read_jwt(&out));

    println!("\nA cb2 token becomes one for another service");
    let audit = |draft: &mut Draft, _: &Claims| {
        draft.claims.insert("role".into(), "auditor".into());
        Ok(())
    };
    let other = bridge.change(&changed, "billing", Options::new().scope("read").change(&audit)).await?;
    say("out: cb2", &bridge.open(&other, "billing", usual()).await?);

    println!("\nYour own login makes a cb2 token");
    let ben = bridge.issue(&Grant::new("ben", "web", "orders").scope("read"))?;
    say("out: cb2", &bridge.open(&format!("Bearer {ben}"), "orders", usual()).await?);
    let active = |answer: &serde_json::Value| if answer["active"] == true { "active" } else { "not active" };
    println!("  orders asks about it:  {}", active(&bridge.introspect(&ben, "orders").await?));
    println!("  billing asks about it: {}", active(&bridge.introspect(&ben, "billing").await?));

    println!("\nA request to your token endpoint");
    let form = |audience: &'static str| {
        [
            ("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange"),
            ("subject_token", jwt.as_str()),
            ("subject_token_type", "urn:ietf:params:oauth:token-type:access_token"),
            ("audience", audience),
        ]
    };
    let good = bridge.answer(form("orders"), None).await?;
    let bad = bridge.answer(form("payroll"), None).await?;
    let text = |value: &serde_json::Value| value.as_str().unwrap_or_default().to_owned();
    let made = text(&good.body["access_token"]);
    println!("  for orders:  {}, {} {}", good.status, text(&good.body["token_type"]), &made[..9]);
    println!("  for payroll: {}, {}", bad.status, text(&bad.body["error"]));
    Ok(())
}
