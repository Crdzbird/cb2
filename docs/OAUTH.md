# cb2 with OAuth and JWT

How to use cb2 where OAuth 2.0 is in play, without giving up the login
provider or the JWT library you have. There are three ways. Each stands
alone, and they also work together:

| way | use it when | what changes |
|---|---|---|
| [Exchange](#way-1-exchange-a-jwt-for-a-cb2-token) | someone else signs your users in (Google, Auth0, Keycloak, Entra) | a server of yours swaps their JWT for a cb2 token; your services see only cb2 |
| [Issue](#way-2-issue-cb2-from-your-own-login-server) | you run the login server | access tokens are cb2 from the start; services and gateways that do not know cb2 ask the login server |
| [Hand out](#way-3-hand-out-a-jwt) | an outside service wants a JWT | a server of yours swaps a cb2 token for a short JWT made for that service |

The packages `cb2-oauth` do this for servers. They use the established JWT
library of each language, so the cb2 engine has no JWT code in it, and they
all decide the cases of `oauth/vectors/cases.json` the same way. There is one
for [JavaScript](../oauth/js/README.md), [Python](../oauth/python/README.md),
[Java and Kotlin](../oauth/java/README.md), [.NET](../oauth/dotnet/README.md)
and [Go](../oauth/go/README.md).

A client, such as an app or a browser, needs none of this. To a client an
access token is a string to send along.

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

## Way 1: exchange a JWT for a cb2 token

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

## Way 2: issue cb2 from your own login server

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

## Way 3: hand out a JWT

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
