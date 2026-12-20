# cb2-oauth for Rust

Use [cb2](https://crdzbird.github.io/cb2/) tokens where OAuth and JWT are in
play, and keep the login provider and the JWT library you have. One
object, `Bridge`, does it in both directions:

| call | what it does |
|---|---|
| `from_jwt` | the JWT of a login provider becomes your cb2 token |
| `to_jwt` | your cb2 token becomes a JWT for an outside partner |
| `open` | gives a service the claims of a token, or refuses it |
| `issue` | makes a cb2 token when you signed the user in yourself |
| `change` | a cb2 token becomes another one, for another service for example |

Any token can be [changed on the way](#change-anything-on-the-way).

JWTs are read by [jsonwebtoken](https://github.com/Keats/jsonwebtoken). What
is checked, and in which order, is written in
[cb2 with OAuth and JWT](https://crdzbird.github.io/cb2/docs/oauth.html).
This is a crate for servers; a browser or an app only carries the token.
It is version 0.5.0, and nobody but its author has reviewed it.

New to this? [Follow a token step by step](https://crdzbird.github.io/cb2/oauth.html)
in your browser, or read
[one program that does all of this](https://github.com/Crdzbird/cb2/blob/main/oauth/rust/examples/bridge/main.rs).
It runs without an account anywhere.

## Install

```sh
cargo add cb2-oauth cb2-token
```

It needs Rust 1.88 or later and runs on tokio. If your program uses
jsonwebtoken with `rust_crypto`, turn the default feature off and that one on.

## From a login provider to your services

Your users sign in somewhere else, and your services want a cb2 token. Set it
up once, then it is one call each:

```rust
use cb2_oauth::{Bridge, Options, providers};

let bridge = Bridge::builder("https://me.example")
    .key(&std::env::var("CB2_KEY")?)
    .trust(providers::keycloak("https://login.example/realms/main", "my-api"))
    .services(["orders", "billing"])
    .build()?;

let token = bridge.from_jwt(jwt, "orders", Options::new()).await?;
let claims = bridge.open(authorization, "orders", Options::new()).await?;
```

`providers` has `google`, `auth0`, `entra` and `keycloak` with the settings of
each. `from_jwt` and `open` take the token or the whole `Authorization`
header. With Google give the nonce of the login:
`Options::new().checks(JwtChecks { nonce: Some(nonce), ..Default::default()
})`.

## Change anything on the way

Give a function. It gets the token before it is made, to change in place, and
the claims of the old one:

```rust
let mine = |draft: &mut Draft, old: &Claims| {
    draft.subject = user_id_of(&old["email"]);
    draft.scope = vec!["read".into()];
    draft.claims.insert("role".into(), "admin".into());
    Ok(())
};
let token = bridge.from_jwt(jwt, "orders", Options::new().change(&mine)).await?;
```

It works the same in `to_jwt` and `change`. Given once when you make the
bridge, it sees every token. When the function fails, no token is made and the
caller gets its error.

A change does not wait: look things up before the call.

What it cannot change: who makes the token, for whom it is, and that it ends
when the old one ends. A scope it adds is your word, not the provider's.

## To a partner that wants a JWT

```rust
let key = EncodingKey::from_ec_pem(pem)?;
let bridge = Bridge::builder("https://me.example")
    .key(&std::env::var("CB2_KEY")?)
    .services(["orders"])
    .partners(["https://partner.example"], SigningKey { key, key_id: "2026-12".into(), algorithm: Algorithm::ES256 })
    .build()?;
let jwt = bridge.to_jwt(token, "https://partner.example", Options::new()).await?;
```

The partner checks it with your public key, which is `bridge.jwks()`. Serve
that as JSON. Make the key pair for this alone.

## When something is refused

An `Error` has `status()`, which is 401, 403, 503 or 400 for a refusal, and
`refusal()` gives the code and the reason for your log. Say no more than the
status to the client.

`answer` is all of this as a token endpoint (RFC 8693), and `introspect` tells
a service without a key whether a token is good (RFC 7662).

## The parts, one by one

`Bridge` is made of parts that also work alone, for what it leaves out: an
`Exchange`, `AccessTokens` and a `HandOut`.

### Way 1: exchange the provider's JWT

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

With two providers each needs a name of its own or `subject`, so that a user of
one cannot become a user of the other.

#### Signing in with Google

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

### Way 2: issue cb2 from your login server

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

### Way 3: hand out a JWT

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

### At a token endpoint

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
