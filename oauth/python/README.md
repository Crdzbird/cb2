# cb2-oauth for Python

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

JWTs are read by [PyJWT](https://github.com/jpadilla/pyjwt). What is
checked, and in which order, is written in
[cb2 with OAuth and JWT](https://crdzbird.github.io/cb2/docs/oauth.html).
This is a package for servers; a browser or an app only carries the token.
It is version 0.5.0, and nobody but its author has reviewed it.

New to this? [Follow a token step by step](https://crdzbird.github.io/cb2/oauth.html)
in your browser, or read
[one program that does all of this](https://github.com/Crdzbird/cb2/blob/main/oauth/python/examples/bridge.py).
It runs without an account anywhere.

## Install

    python -m pip install cb2-oauth

It needs Python 3.10 or later.

## From a login provider to your services

Your users sign in somewhere else, and your services want a cb2 token. Set it
up once, then it is one call each:

```python
import os

from cb2_oauth import Bridge, keycloak

bridge = Bridge(
    issuer="https://me.example",
    key=os.environ["CB2_KEY"],
    trust=[keycloak("https://login.example/realms/main", "my-api")],
    services=["orders", "billing"],
)

token = bridge.from_jwt(jwt, "orders")
claims = bridge.open(request.headers["Authorization"], "orders")
```

`google`, `auth0`, `entra` and `keycloak` know the settings of each.
`from_jwt` and `open` take the token or the whole `Authorization` header. Give
`nonce` with Google: `bridge.from_jwt(id_token, "orders", nonce=nonce)`.

## Change anything on the way

Give a function. It gets the token before it is made, to change in place, and
the claims of the old one:

```python
def mine(draft, old):
    draft.subject = user_id_of(old["email"])
    draft.scope = ["read"]
    draft.claims["role"] = "admin"


token = bridge.from_jwt(jwt, "orders", change=mine)
```

It works the same in `to_jwt` and `change`. Given once when you make the
bridge, it sees every token. When the function fails, no token is made and the
caller gets its error.

What it cannot change: who makes the token, for whom it is, and that it ends
when the old one ends. A scope it adds is your word, not the provider's.

## To a partner that wants a JWT

```python
bridge = Bridge(
    issuer="https://me.example",
    key=os.environ["CB2_KEY"],
    services=["orders"],
    partners=["https://partner.example"],
    signing=SigningKey(os.environ["PARTNER_PEM"], "2026-12", "ES256"),
)
jwt = bridge.to_jwt(token, "https://partner.example")
```

The partner checks it with your public key, which is `bridge.jwks()`. Serve
that as JSON. Make the key pair for this alone.

## When something is refused

An `OAuthError` has `status`, which is 401, 403, 503 or 400, for your answer,
and `reason` for your log. Say no more than the status to the client.

`answer` is all of this as a token endpoint (RFC 8693), and `introspect` tells
a service without a key whether a token is good (RFC 7662).

## The parts, one by one

`Bridge` is made of parts that also work alone, for what it leaves out: an
`Exchange`, `AccessTokens` and a `HandOut`.

### Way 1: exchange the provider's JWT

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

With two providers each needs a name of its own or `subject`, so that a user of
one cannot become a user of the other.

#### Signing in with Google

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

### Way 2: issue cb2 from your login server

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

### Way 3: hand out a JWT

```python
hand_out = HandOut(
    tokens=tokens,
    accepts=["orders"],
    signing=Signing(issuer="https://me.example", key=private_key, key_id="2026-12", algorithm="ES256"),
    audiences={"https://partner.example": Service(scopes=["read"], lifetime=120)},
)
jwt = hand_out.exchange(cb2_token, audience="https://partner.example").token
```

### At a token endpoint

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
