# cb2-oauth for Python

Use [cb2](https://crdzbird.github.io/cb2/) tokens where OAuth and JWT are in
play, and keep the login provider and the JWT library you have. There are
three ways, and each works without the others:

| way | use it when |
|---|---|
| `Exchange` | someone else signs your users in: their JWT becomes your cb2 token |
| `AccessTokens`, `introspect`, `key_list` | you run the login server and it issues cb2 |
| `HandOut` | an outside service wants a JWT: your cb2 token becomes one |

JWTs are read by [PyJWT](https://github.com/jpadilla/pyjwt). What is
checked, and in which order, is written in
[cb2 with OAuth and JWT](https://crdzbird.github.io/cb2/docs/oauth.html).
This is a package for servers; a browser or an app only carries the token.
It is version 0.5.0, and nobody but its author has reviewed it.

New to this? [Follow a token step by step](https://crdzbird.github.io/cb2/oauth.html)
in your browser, or read
[one program that shows all three ways](https://github.com/Crdzbird/cb2/blob/main/oauth/python/examples/three_ways.py).
It runs without an account anywhere.

## Install

    python -m pip install cb2-oauth

It needs Python 3.10 or later.

## Way 1: exchange the provider's JWT

```python
import os

from cb2 import LocalKey
from cb2_oauth import AccessTokens, Exchange, JwtIssuer, JwtVerifier

jwts = JwtVerifier(
    [
        JwtIssuer(
            issuer="https://login.example/realms/main",
            audience="my-api",
            algorithms=["RS256"],
            jwks_uri="https://login.example/realms/main/protocol/openid-connect/certs",
            type="JWT",
        )
    ]
)
tokens = AccessTokens(issuer="https://me.example", keys=[LocalKey.from_paserk(os.environ["CB2_KEY"])])
exchange = Exchange(jwts=jwts, tokens=tokens, audiences=["orders", "billing"])

issued = exchange.exchange(jwt, audience="orders")
```

`type` is the `typ` in the header of the provider's access tokens. Leave it
out when that is `at+jwt`, which is safer; many providers still write `JWT`.
`audience` has to be the name of your service at the provider. If it is the
id of a client, an ID token could pass for an access token.

The service then opens the cb2 token:

```python
claims = tokens.verify(issued.token, audience="orders", scope="read")
```

With two providers each needs `subject`, so that a user of one cannot become
a user of the other: `subject=lambda claims: "google|" + claims["sub"]`.

### Signing in with Google

Google's access tokens are not JWTs. Its ID token is, and it names your
client:

```python
google = JwtIssuer(
    issuer="https://accounts.google.com",
    accepts="id_token",
    audience="1234.apps.googleusercontent.com",
    algorithms=["RS256"],
    jwks_uri="https://www.googleapis.com/oauth2/v3/certs",
    scopes=["read"],
)
session = Exchange(jwts=JwtVerifier([google]), tokens=tokens, audiences=["orders"]).exchange(
    id_token, audience="orders", nonce=nonce_of_this_login
)
```

## Way 2: issue cb2 from your login server

```python
issued = tokens.issue(subject="user-1", client_id="web", audience="orders", scope="read")
```

A service without the key asks your server. `introspect` makes the answer;
authenticate the service first and give its name as `audience`:

```python
answer = introspect(tokens, form["token"], audience="orders")
```

With a signing pair (`cb2.SecretKey`) services can check tokens alone. Serve
`key_list([signer])` as JSON, and in the service:

```python
tokens = AccessTokens(issuer="https://me.example", keys=remote_keys("https://me.example/cb2-keys"))
```

## Way 3: hand out a JWT

```python
hand_out = HandOut(
    tokens=tokens,
    accepts=["orders"],
    signing=Signing(issuer="https://me.example", key=private_key, key_id="2026-12", algorithm="ES256"),
    audiences={"https://partner.example": Service(scopes=["read"], lifetime=120)},
)
jwt = hand_out.exchange(cb2_token, audience="https://partner.example").token
```

## At a token endpoint

`token_endpoint` takes the body of an RFC 8693 request, after you
authenticated the client, and gives the status and the JSON of the answer:

```python
answer = token_endpoint(body, exchange=exchange, hand_out=hand_out)
if answer.refusal:
    log.info("exchange refused: %s", answer.refusal.reason)
```

## Refusals

Everything raises an `OAuthError`. `code` is what to answer; `reason` says
which check failed and belongs in your log. `temporarily_unavailable` means
that the provider's keys could not be fetched.

## Licence

MIT
