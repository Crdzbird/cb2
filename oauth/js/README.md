# cb2-oauth for JavaScript

Use [cb2](https://crdzbird.github.io/cb2/) tokens where OAuth and JWT are in
play, and keep the login provider and the JWT library you have. There are
three ways, and each works without the others:

| way | use it when |
|---|---|
| `Exchange` | someone else signs your users in: their JWT becomes your cb2 token |
| `AccessTokens`, `introspect`, `keyList` | you run the login server and it issues cb2 |
| `HandOut` | an outside service wants a JWT: your cb2 token becomes one |

JWTs are read by [jose](https://github.com/panva/jose). What is checked, and
in which order, is written in
[cb2 with OAuth and JWT](https://crdzbird.github.io/cb2/docs/oauth.html).
This is a package for servers; a browser or an app only carries the token.
It is version 0.5.0, and nobody but its author has reviewed it.

New to this? [Follow a token step by step](https://crdzbird.github.io/cb2/oauth.html)
in your browser, or read
[one program that shows all three ways](https://github.com/Crdzbird/cb2/blob/main/oauth/js/examples/three-ways.mjs).
It runs without an account anywhere.

## Install

    npm install cb2 cb2-oauth

It needs Node 22.12 or later.

## Way 1: exchange the provider's JWT

```js
import { load } from "cb2";
import { AccessTokens, Exchange, JwtVerifier } from "cb2-oauth";

const cb2 = await load();

const jwts = new JwtVerifier({
    issuers: [{
        issuer: "https://login.example/realms/main",
        audience: "my-api",
        algorithms: ["RS256"],
        jwksUri: "https://login.example/realms/main/protocol/openid-connect/certs",
        type: "JWT",
    }],
});
const tokens = new AccessTokens(cb2, {
    issuer: "https://me.example",
    keys: [cb2.LocalKey.fromPaserk(process.env.CB2_KEY)],
});
const exchange = new Exchange({ jwts, tokens, audiences: ["orders", "billing"] });

const { token, expiresIn } = await exchange.exchange(jwt, { audience: "orders" });
```

`type` is the `typ` in the header of the provider's access tokens. Leave it
out when that is `at+jwt`, which is safer; many providers still write `JWT`.
`audience` has to be the name of your service at the provider. If it is the
id of a client, an ID token could pass for an access token.

The service then opens the cb2 token:

```js
const claims = await tokens.verify(token, { audience: "orders", scope: "read" });
```

With two providers each needs `subject`, so that a user of one cannot become
a user of the other: `subject: ({ sub }) => "google|" + sub`.

### Signing in with Google

Google's access tokens are not JWTs. Its ID token is, and it names your
client:

```js
const jwts = new JwtVerifier({
    issuers: [{
        issuer: "https://accounts.google.com",
        accepts: "id_token",
        audience: "1234.apps.googleusercontent.com",
        algorithms: ["RS256"],
        jwksUri: "https://www.googleapis.com/oauth2/v3/certs",
        scopes: ["read"],
    }],
});
const session = await new Exchange({ jwts, tokens, audiences: ["orders"] })
    .exchange(idToken, { audience: "orders", nonce: nonceOfThisLogin });
```

## Way 2: issue cb2 from your login server

```js
const issued = tokens.issue({ subject: "user-1", clientId: "web", audience: "orders", scope: "read" });
```

A service without the key asks your server. `introspect` makes the answer;
authenticate the service first and give its name as `audience`:

```js
response.json(await introspect(tokens, request.body.token, { audience: "orders" }));
```

With a signing pair (`cb2.SecretKey`) services can check tokens alone. Serve
`keyList(cb2, [signer])` as JSON, and in the service:

```js
const tokens = new AccessTokens(cb2, {
    issuer: "https://me.example",
    keys: remoteKeys(cb2, "https://me.example/cb2-keys"),
});
```

## Way 3: hand out a JWT

```js
const handOut = new HandOut({
    tokens,
    accepts: ["orders"],
    signing: { issuer: "https://me.example", key: privateKey, keyId: "2026-12", algorithm: "ES256" },
    audiences: { "https://partner.example": { scopes: ["read"], lifetime: 120 } },
});
const { token: jwt } = await handOut.exchange(cb2Token, { audience: "https://partner.example" });
```

## At a token endpoint

`tokenEndpoint` takes the body of an RFC 8693 request, after you
authenticated the client, and gives the status and the JSON of the answer:

```js
const { status, body, refusal } = await tokenEndpoint(text, { exchange, handOut });
if (refusal) console.info("exchange refused:", refusal.reason);
response.status(status).json(body);
```

## Refusals

Everything throws an `OAuthError`. `code` is what to answer; `reason` says
which check failed and belongs in your log. `temporarily_unavailable` means
that the provider's keys could not be fetched.

## Licence

MIT
