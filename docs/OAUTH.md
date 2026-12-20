# cb2 with OAuth and JWT

Your users sign in with Google, Auth0, Entra or Keycloak, and those speak
JWT. You can still use cb2 tokens for your own services. This page shows how,
first with examples and then with every rule.

Each example is about the same small company. Its users have an **app**. Its
**orders** service shows them their orders. A **partner** ships the goods.

## Which way do you need

| your situation | way | in one sentence |
|---|---|---|
| someone else signs your users in | [1, exchange](#way-1-exchange-a-jwt-for-a-cb2-token) | their JWT goes in, your cb2 token comes out |
| you run the login server yourself | [2, issue](#way-2-issue-cb2-from-your-own-login-server) | it hands out cb2 tokens from the start |
| an outside service wants a JWT from you | [3, hand out](#way-3-hand-out-a-jwt) | your cb2 token goes in, a short JWT comes out |

Each works without the others. You can also
[click through all three in your browser](https://crdzbird.github.io/cb2/oauth.html),
with real tokens, and try to cheat.

## Way 1: exchange a JWT for a cb2 token

![Way 1: the app signs in at the login provider and gets a JWT, swaps it at your server for a cb2 token, and calls the orders service with that.](images/oauth-exchange.svg)

Ana signs in, and the provider gives the app this JWT. Read it as: ana may
read and write in `my-api`, says login.example.

```json
{
  "iss": "https://login.example",
  "aud": "my-api",
  "sub": "ana",
  "client_id": "web",
  "scope": "read write",
  "exp": 1797770569
}
```

Once, when your server starts, you say whose JWTs you trust and which of your
services tokens may be for:

```js
const tokens = new AccessTokens(cb2, {
    issuer: "https://me.example",
    keys: [cb2.LocalKey.fromPaserk(process.env.CB2_KEY)],
});
const exchange = new Exchange({
    jwts: new JwtVerifier({
        issuers: [{
            issuer: "https://login.example",
            audience: "my-api",
            algorithms: ["ES256"],
            jwksUri: "https://login.example/keys",
        }],
    }),
    tokens,
    audiences: ["orders", "billing"],
});
```

Then, for each sign-in, one call:

```js
const ana = await exchange.exchange(jwt, { audience: "orders", scope: "read" });
```

`ana.token` is `cb2.local.ScGa5oxSdzPDm14w...`, and this is inside. It is for
one service, may only read, and ends when the JWT does:

```json
{
  "iss": "https://me.example",
  "aud": "orders",
  "sub": "ana",
  "client_id": "web",
  "scope": "read",
  "exp": "2026-12-20T12:42:49+00:00",
  "iat": "2026-12-20T12:32:49+00:00",
  "jti": "0b4b8957-76f8-4307-9485-f1072f832617",
  "origin": { "iss": "https://login.example" }
}
```

The orders service opens it, and that is all it has to know about logins:

```js
const claims = await tokens.verify(token, { audience: "orders", scope: "read" });
console.log(`welcome ${claims.sub}`);
```

What happens when something is wrong:

| someone tries | answer |
|---|---|
| a JWT signed with another key | refused, `signature` |
| the ID token in place of the access token | refused, `type` or `id_token` |
| a JWT that has ended | refused, `expired` |
| more scopes than the JWT has | refused, `scope` |
| the token for orders at the billing service | refused, `audience_mismatch` |

### The same as an HTTP request

If other programs of yours should swap tokens too, offer it as a token
endpoint. They send:

```http
POST /token HTTP/1.1
Host: me.example
Content-Type: application/x-www-form-urlencoded

grant_type=urn:ietf:params:oauth:grant-type:token-exchange
&subject_token=eyJhbGciOiJFUzI1NiIs...
&subject_token_type=urn:ietf:params:oauth:token-type:access_token
&audience=orders
&scope=read
```

Your handler authenticates the program that asks, then passes the body on:

```js
const { status, body } = await tokenEndpoint(form, { exchange });
```

and `body` is the JSON to answer with:

```json
{
  "access_token": "cb2.local.HhiuCXUY88Xu5k0q...",
  "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
  "token_type": "Bearer",
  "expires_in": 600,
  "scope": "read"
}
```

For a service you did not name it is status 400 and
`{ "error": "invalid_target" }`.

### With Google

Google gives your server an ID token and no JWT to call services with. Say
so, and give the nonce of the login:

```js
const google = {
    issuer: "https://accounts.google.com",
    accepts: "id_token",
    audience: "1234.apps.googleusercontent.com",
    algorithms: ["RS256"],
    jwksUri: "https://www.googleapis.com/oauth2/v3/certs",
    scopes: ["read"],
};
const signIn = new Exchange({ jwts: new JwtVerifier({ issuers: [google] }), tokens, audiences: ["orders"] });
const session = await signIn.exchange(idToken, { audience: "orders", nonce });
```

The settings for Auth0, Entra and Keycloak are under [Providers](#providers).

## Way 2: issue cb2 from your own login server

![Way 2: the app signs in at your login server, gets a cb2 token and calls the orders service, which asks your login server whether the token is good.](images/oauth-issue.svg)

Ben signed in, and your login server checked the password. It makes the
token:

```js
const ben = tokens.issue({ subject: "ben", clientId: "web", audience: "orders", scope: "read" });
```

A service has two ways to check it. With the key it opens the token itself,
as in way 1. Without the key, or without knowing cb2 at all, it asks your
login server:

```js
const answer = await introspect(tokens, token, { audience: "orders" });
```

```json
{
  "active": true,
  "token_type": "Bearer",
  "iss": "https://me.example",
  "sub": "ben",
  "aud": "orders",
  "client_id": "web",
  "scope": "read",
  "exp": 1797770569,
  "iat": 1797769969,
  "jti": "0b4b8957-76f8-4307-9485-f1072f832617"
}
```

For a token that ended, is forged, or is for another service the answer is
`{ "active": false }` and nothing more.

## Way 3: hand out a JWT

![Way 3: the orders service swaps its cb2 token at your server for a JWT and calls the partner with that.](images/oauth-hand-out.svg)

The partner knows JWT and not cb2. You sign with a key pair made for this
alone, and the partner gets its public half from you:

```js
const handOut = new HandOut({
    tokens,
    accepts: ["orders"],
    signing: { issuer: "https://me.example", key: privateKey, keyId: "me-1", algorithm: "ES256" },
    audiences: ["https://partner.example"],
});
const out = await handOut.exchange(ana.token, { audience: "https://partner.example" });
```

`out.token` is an ordinary JWT, good for five minutes:

```json
{
  "iss": "https://me.example",
  "aud": "https://partner.example",
  "sub": "ana",
  "client_id": "web",
  "scope": "read",
  "exp": 1797770269,
  "iat": 1797769969,
  "jti": "0bfd3837-3729-4c19-89bb-a039f4f9fdd9"
}
```

## Run it yourself

This is one program in seven languages. It has a made-up login provider
inside, so it needs no account, and it goes through everything above. From a
clone of the repository:

| language | program | run it |
|---|---|---|
| JavaScript | [three-ways.mjs](../oauth/js/examples/three-ways.mjs) | `node examples/three-ways.mjs` in `oauth/js` |
| Python | [three_ways.py](../oauth/python/examples/three_ways.py) | `python examples/three_ways.py` in `oauth/python` |
| Java | [ThreeWays.java](../oauth/java/src/example/java/ThreeWays.java) | `./gradlew -q :cb2-oauth:threeWays` in `bindings/java` |
| C# | [Program.cs](../oauth/dotnet/examples/ThreeWays/Program.cs) | `dotnet run --project examples/ThreeWays` in `oauth/dotnet` |
| Go | [main.go](../oauth/go/examples/threeways/main.go) | `go run ./examples/threeways` in `oauth/go` |
| Rust | [main.rs](../oauth/rust/examples/three_ways/main.rs) | `cargo run --example three_ways` in `oauth/rust` |
| PHP | [three_ways.php](../oauth/php/examples/three_ways.php) | `php examples/three_ways.php` in `oauth/php` |

All of them print this:

```text
Way 1: the JWT of a login provider becomes a cb2 token of yours
  in:  JWT from https://login.example: ana, for my-api, may read write
  out: cb2 from https://me.example: ana, for orders, may read
  orders opens it:  welcome ana
  billing opens it: refused, audience_mismatch
  a forged JWT:     refused, signature

Way 2: your own login server issues cb2
  out: cb2 from https://me.example: ben, for orders, may read
  orders asks about it:  active, ben may read
  billing asks about it: not active

Way 3: a cb2 token becomes a JWT for an outside service
  in:  cb2 from https://me.example: ana, for orders, may read
  out: JWT from https://me.example: ana, for https://partner.example, may read

Way 1 as a request to a token endpoint
  for orders:  200, Bearer cb2.local
  for payroll: 400, invalid_target
```

Each package has its own page with how to install it:
[JavaScript](../oauth/js/README.md), [Python](../oauth/python/README.md),
[Java and Kotlin](../oauth/java/README.md), [.NET](../oauth/dotnet/README.md),
[Go](../oauth/go/README.md), [Rust](../oauth/rust/README.md) and
[PHP](../oauth/php/README.md). They use the established JWT library of each
language, so the cb2 engine has no JWT code in it, and they all decide the
cases of `oauth/vectors/cases.json` the same way. They are for servers: to an
app or a browser a token is a string to send along.

From here on this page is the reference: what is checked, in which order, and
why.

## What stays JWT

- **ID tokens.** OpenID Connect says an ID token is a JWT. It tells one
  client who signed in, and it is not for calling a service. `cb2-oauth`
  takes one only where you say so, for [signing in](#signing-in-with-an-id-token),
  and refuses it in place of an access token.
- **Tokens of other people's services,** which is what way 3 is for.

An access token has no fixed format in OAuth (RFC 6749, section 1.4), so it
may be a cb2 token.

## What this does not give you

The exchange does not make a login safe against quantum computers. Whoever
can forge the provider's signature can get a cb2 token for it. The cb2 token
is safe from then on.

## The access token

A cb2 access token is a claims token, `cb2.local` or `cb2.public`, with the
claims RFC 9068 gives a JWT access token:

| claim | in the token | from a JWT |
|---|---|---|
| `iss` | your issuer, not the provider | set |
| `sub` | the user | `sub`, or what your mapping makes of it |
| `aud` | one service | set |
| `exp`, `iat` | RFC 3339 text | `exp` is never later than that of the JWT |
| `jti` | a fresh random id | set |
| `client_id` | the client the token was given to | `client_id`, else `azp`, `appid` or `cid` |
| `scope` | names separated by one space | `scope`, else `scp` as text or a list |
| `origin` | the provider's `iss` and, when there is one, `jti` | set by the exchange, for your logs |

Every other claim of a JWT is left out unless you name it.

**The implicit assertion** of an access token is the text
`cb2-oauth access token`. It is not sent. It keeps apart a token made as an
access token and any other cb2 token made with the same key: neither opens
as the other.

**One audience.** A cb2 token is for one service. A client that calls two
services asks for two tokens, naming the service with `resource` (RFC 8707)
or `audience` (RFC 8693).

## What way 1 checks

The JWT is checked in this order, and the first failure is the answer.
Every implementation has to give the reason in the second column.

| check | reason |
|---|---|
| it is at most 16,384 characters | `too_large` |
| it is a signed JWT whose header and claims are JSON objects, without `crit` in the header | `malformed` |
| its `iss` is one of the issuers you named | `unknown_issuer` |
| its `alg` is one you allowed for this issuer | `algorithm` |
| its `typ` is the one you expect, by default `at+jwt` | `type` |
| its signature is right under the key of this issuer that `kid` names | `signature` |
| it has an `exp`, which is later than now | `expired` |
| its `nbf`, when there is one, is not later than now | `not_yet_valid` |
| its `aud` has the audience you named for this issuer | `audience` |
| it is not an ID token | `id_token` |
| it has a `sub` and names a client | `missing_claim` |
| it has no `cnf`, or you say that its proof was checked | `sender_constrained` |

To the outside all of them are `invalid_token`. The reason is for your log.
When the keys of the issuer cannot be fetched, that is no fault of the token,
and the answer is `temporarily_unavailable`.

**Algorithms** are a list you give for each issuer. The token never chooses.
Only signatures with a key pair can be on the list: an implementation MUST
refuse `none` and the `HS` algorithms when it is set up, since a shared
secret and a published key must never be mistaken for each other.

**Keys** come from the issuer's key list at an address you give, over HTTPS.
The headers `jku`, `jwk`, `x5u` and `x5c` of a token are ignored. A token
that names an unknown key makes the list be fetched again, at most once
every 30 seconds, so that made-up key names cannot flood the provider. A key
with the member `issuer`, as Microsoft Entra writes it, is only for tokens of
that issuer; `{tenantid}` in it stands for any tenant.

**The type.** RFC 9068 gives access tokens the type `at+jwt`, which an ID
token does not have. Many providers still write `JWT`. You can allow that
for one issuer. Then the token is refused as an ID token when it has any of
`nonce`, `at_hash`, `c_hash` or `s_hash`, or when its claim `typ` is `ID`,
as Keycloak writes it. The audience is the other guard: it has to be the
name of your service and never the id of a client.

**Users of two providers.** `sub` is unique only within one provider. With
more than one issuer, an implementation MUST refuse to start until each
issuer has a mapping that makes the subjects differ, or else a user of one
provider could become a user of the other.

**What comes out** never outlives the JWT and never has more scopes. Asking
for a scope the JWT does not have is `invalid_scope`.

**Tokens tied to a client** (DPoP or mutual TLS) have a `cnf`. The proof can
be checked only where the request arrives. The exchange refuses such a
token, unless the call says that the proof was checked there. The cb2 token
it gives is then not tied to anything; keep it inside your system, or give
it a `cnf` of its own as [SENDER_CONSTRAINT.md](SENDER_CONSTRAINT.md) says.

### Signing in with an ID token

Some providers have no access token you could exchange. Google's is not a
JWT and only Google can read it; what your server gets from a login there
is an ID token. It is made for one client, so it may be exchanged only by
the server of that client.

Say for such an issuer that it accepts an `id_token`. The audience is then
the id of your client. The checks are those above up to the audience, with
the type `JWT` unless you say another, and then these in place of the rest:

| check | reason |
|---|---|
| its `azp`, when there is one, is your client or another you named, and with several audiences there is one | `client` |
| it is not an access token: no `scope`, no `scp`, and the claim `typ` is not `Bearer` | `access_token` |
| its `nonce` is the one you sent with the login; a token with a `nonce` needs the caller to give it, and a caller who gives one needs a token with it | `nonce` |
| it has a `sub` | `missing_claim` |
| it has no `cnf` | `sender_constrained` |

An ID token says who someone is and not what they may do. The scopes of the
cb2 token are those you give the issuer, a list or a function of the
claims, and none when you give nothing.

One set of rules takes one kind of token from an issuer. For both, make two.

### At the token endpoint

The exchange can also be an endpoint for others, as RFC 8693 describes. It
takes the form of the request and gives the answer:

| parameter | value |
|---|---|
| `grant_type` | `urn:ietf:params:oauth:grant-type:token-exchange` |
| `subject_token` | the token to exchange |
| `subject_token_type` | `urn:ietf:params:oauth:token-type:access_token`, `...:id_token` or `...:jwt`; the first two have to be what the issuer is set up for |
| `audience` or `resource` | the service the new token is for; one you allow |
| `scope` | optional, fewer scopes than before |
| `requested_token_type` | optional; `...:jwt` asks for a JWT, way 3 |

The answer has `access_token`, `issued_token_type`, `token_type` (`Bearer`),
`expires_in` and `scope`. A refusal is `invalid_request`, `invalid_target`,
`invalid_scope` or `invalid_grant`, which is what a token endpoint answers
for a bad `subject_token`.

An exchange with an actor token (delegation) is not supported and refused
as `invalid_request`. Your server has to authenticate the client before it
calls the exchange.

## What way 2 answers

Your login server makes the access token with the same function the exchange
uses. A service checks it by itself with the key, or without knowing cb2:

**Introspection** (RFC 7662). The service or gateway posts the token to your
login server and gets its claims. The times are numbers there, as RFC 7662
says. A token that is expired, forged or made for another service gives
`{"active": false}` and nothing else. The endpoint has to authenticate who
asks, and tells each service only about tokens made for it.

**Keys of `cb2.public`.** The services need the public half. The key list is a
JSON document at an address you choose:

```json
{ "keys": [ { "kid": "kcb2.pid.mF3...", "key": "kcb2.public.Ab8..." } ] }
```

The first key is the one in use. To change keys, publish the new one, wait
until every service has fetched the list, then sign with it, and take the
old one away when its last token has ended. This is not a JSON Web Key Set:
no registered key type stands for the pair of Ed25519 and ML-DSA-65.

## What way 3 writes

A cb2 token is opened, and a new JWT is made from its claims for one outside
service, signed with a key pair of yours through your JWT library. It has
the form of RFC 9068: type `at+jwt`, and `iss`, `sub`, `aud`, `exp`, `iat`,
`jti`, `client_id` and `scope`. It ends when the cb2 token does, or sooner.
Nothing else of the cb2 token goes in unless you name it.

The outside service finds your public key in an ordinary JSON Web Key Set.
Make its key for this alone. It is a classical signature with everything
that means; keep these JWTs to minutes.

A cb2 token that is tied to a client is opened with its proof first, as
always. Without one it is refused.

## Providers

| provider | what to exchange | what to set |
|---|---|---|
| Google | the ID token; the access token is not a JWT | issuer `https://accounts.google.com`, accepts `id_token`, audience your client id, RS256, keys `https://www.googleapis.com/oauth2/v3/certs`. With an Android or iOS app name its client id too |
| Auth0 | the access token for an API you registered; without an API it is not a JWT | issuer `https://<tenant>/` with the slash, audience the identifier of the API, RS256, keys `https://<tenant>/.well-known/jwks.json`, type `JWT`, or `at+jwt` with the RFC 9068 profile |
| Microsoft Entra | the access token for an API you registered, never one for Microsoft Graph | issuer `https://login.microsoftonline.com/<tenant id>/v2.0`, audience the client id of the API, RS256, keys `https://login.microsoftonline.com/<tenant id>/discovery/v2.0/keys`, type `JWT`. Name every tenant you let in |
| Keycloak | the access token, with an audience mapper for your service | issuer the address of the realm, audience what the mapper adds, RS256, keys `<realm>/protocol/openid-connect/certs`, type `JWT`, or `at+jwt` when the client is set to RFC 9068 |

`node oauth/providers.mjs try` in a clone of the repository exchanges a token
of your own provider, given on standard input, and says what became of it.
Only Keycloak has been tried with real tokens by this project.

The `sub` of Entra is different for each app. To know the same person in
two apps, make the subject from `tid` and `oid`.

## Standards used

RFC 6749 (OAuth 2.0), RFC 7662 (introspection), RFC 8693 (token exchange),
RFC 8707 (resource indicators), RFC 9068 (JWT access tokens), RFC 9449
(DPoP), RFC 8725 and its successor in draft (how to use JWT safely), and
OpenID Connect Core 1.0.
