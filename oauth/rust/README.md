# cb2-oauth for Rust

Use [cb2](https://crdzbird.github.io/cb2/) tokens where OAuth and JWT are in
play, and keep the login provider and the JWT library you have. There are
three ways, and each works without the others:

| way | use it when |
|---|---|
| `Exchange` | someone else signs your users in: their JWT becomes your cb2 token |
| `AccessTokens`, `introspect`, `key_list` | you run the login server and it issues cb2 |
| `HandOut` | an outside service wants a JWT: your cb2 token becomes one |

JWTs are read by [jsonwebtoken](https://github.com/Keats/jsonwebtoken). What
is checked, and in which order, is written in
[cb2 with OAuth and JWT](https://crdzbird.github.io/cb2/docs/oauth.html).
This is a crate for servers; a browser or an app only carries the token.
It is version 0.5.0, and nobody but its author has reviewed it.

New to this? [Follow a token step by step](https://crdzbird.github.io/cb2/oauth.html)
in your browser, or read
[one program that shows all three ways](https://github.com/Crdzbird/cb2/blob/main/oauth/rust/examples/three_ways/main.rs).
It runs without an account anywhere.

## Install

```sh
cargo add cb2-oauth cb2-token
```

It needs Rust 1.88 or later and runs on tokio. If your program uses
jsonwebtoken with `rust_crypto`, turn the default feature off and that one on.

## Way 1: exchange the provider's JWT

```rust
use std::sync::Arc;

use cb2::LocalKey;
use cb2_oauth::{AccessTokens, Algorithm, Exchange, JwtIssuer, JwtVerifier, KeySet, Keys};

let keys = KeySet::At("https://login.example/realms/main/protocol/openid-connect/certs".into());
let provider = JwtIssuer::new("https://login.example/realms/main", "my-api", [Algorithm::RS256], keys)
    .token_type("JWT");

let key = LocalKey::from_paserk(&std::env::var("CB2_KEY")?)?;
let tokens = Arc::new(AccessTokens::new("https://me.example", Keys::shared([key])?)?);
let exchange = Exchange::new(JwtVerifier::new([provider])?, Arc::clone(&tokens), ["orders", "billing"])?;

let issued = exchange.exchange(jwt, "orders").await?;
```

`token_type` is the `typ` in the header of the provider's access tokens.
Leave it out when that is `at+jwt`, which is safer; many providers still
write `JWT`. The audience has to be the name of your service at the
provider. If it is the id of a client, an ID token could pass for an access
token.

The service then opens the cb2 token:

```rust
let claims = tokens.verify(token, Expect::audience("orders").scope("read")).await?;
```

With two providers each needs `subject`, so that a user of one cannot become
a user of the other: `.subject(|claims| format!("google|{}", claims["sub"].as_str().unwrap_or_default()))`.

### Signing in with Google

Google's access tokens are not JWTs. Its ID token is, and it names your
client:

```rust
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
```

## Way 2: issue cb2 from your login server

```rust
let issued = tokens.issue(&Grant::new("user-1", "web", "orders").scope("read"))?;
```

A service without the key asks your server. `introspect` makes the answer;
authenticate the service first and give its name as the audience:

```rust
let answer = introspect(&tokens, token, "orders").await?;
```

With signing pairs (`Keys::signing`) services can check tokens alone. Serve
`key_list([&pair])` as JSON, and in the service:

```rust
let tokens = AccessTokens::new("https://me.example", Keys::at("https://me.example/cb2-keys")?)?;
```

## Way 3: hand out a JWT

```rust
let signing = Signing {
    issuer: "https://me.example".into(),
    key,
    key_id: "2026-12".into(),
    algorithm: Algorithm::ES256,
};
let partner = Service { scopes: Some(vec!["read".into()]), lifetime: Some(120) };
let services = Services::default().with("https://partner.example", partner);
let hand_out = HandOut::new(tokens, ["orders"], signing, services)?;

let jwt = hand_out.exchange(cb2_token, "https://partner.example", None, Rules::default()).await?.token;
```

## At a token endpoint

`TokenEndpoint` takes the decoded form of an RFC 8693 request, after you
authenticated the client, and gives the status and the JSON of the answer:

```rust
let endpoint = TokenEndpoint { exchange: Some(exchange), hand_out: Some(&hand_out), nonce: None };
let answer = endpoint.answer(form.iter().map(|(name, value)| (name.as_str(), value.as_str()))).await?;
if let Some(refusal) = &answer.refusal {
    eprintln!("exchange refused: {refusal}");
}
```

## Refusals

A refusal is `Error::Refused`. Its `code` is what to answer; `reason` says
which check failed and belongs in your log. `temporarily_unavailable` means
that the provider's keys could not be fetched. `Error::Mistake` is a mistake
in the program, such as a missing audience.

`ES512` and the algorithms of ML-DSA are not in jsonwebtoken, so a provider
that signs with those cannot be named.

## Licence

MIT
