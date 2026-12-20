# Guide

What cb2 is, how to use it well, and what to do when it says no. Ten
minutes, and no cryptography needed. The examples are in JavaScript, and
every one runs in the
[sandbox](https://crdzbird.github.io/cb2/sandbox.html); the other
languages have the same calls, listed at the end.

## What a token is for

After a login, a server has to recognise the same person on every later
request. It can remember each login in a database, or it can hand out a
note that says who this is and that nobody else could have written. That
note is a token. The client sends it along, and the server checks it.

A token says things about the person and about itself. Each statement is a
claim:

| claim | means | example |
|---|---|---|
| `iss` | who made the token | `https://issuer.example` |
| `sub` | who it is about | `user-1` |
| `aud` | which service it is for | `api` |
| `exp` | when it ends | `2026-12-20T18:00:00Z` |
| `jti` | its own id, different each time | `4f1c2a9e-7b1d` |

You can add your own, such as `role`. Times are text in the form above,
not numbers.

## Issue one and check it

```js
import { load, Cb2Error } from "cb2";

const cb2 = await load();
const key = cb2.LocalKey.generate();

const token = cb2.Token.seal(key, {
    iss: "https://issuer.example",
    aud: "api",
    sub: "user-1",
    exp: new Date(Date.now() + 15 * 60 * 1000).toISOString(),
    role: "admin",
});

const claims = cb2.Token.open(token, key, {
    issuer: "https://issuer.example",
    audience: "api",
});
```

The last argument holds the rules: what this service expects. cb2 will not
open a token until the rules name an issuer and an audience, because
leaving those two out is how a token made for one service gets used on
another. If you do accept any, say so with `allow_any_issuer` or
`allow_any_audience`.

You get the claims only when everything passed. There is no call that
gives you the claims of a token that was refused.

## Choose a kind

**A shared key, `cb2.local`.** The same key makes and opens tokens, and the
contents are encrypted. Use it when the servers that issue and the servers
that check are yours. It is small, fast and the right choice for most
sessions.

**A key pair, `cb2.public`.** The secret half signs and the public half
checks, so you can let others check your tokens without letting them make
any. The contents can be read by anyone. Each token carries two
signatures, Ed25519 and ML-DSA-65, and needs both, which makes it about
4,800 characters long. That is too long for a cookie, which holds 4,096
bytes, and close to the limits some servers have for a header.

**Compact, `cb3.local` and `cb3.public`.** The same two with the contents
written in fewer bytes; a shared-key token shrinks to about half. This
format is still experimental and can change, so do not store such tokens.

## Look after the key

Whoever has the key can make tokens for anyone.

- Make it once, with `LocalKey.generate()`, and turn it into text with
  `toPaserk()`. Read it back with `LocalKey.fromPaserk(text)`.
- Keep that text in a secret store. Never put it in the source code, a log
  or anything a browser or an app downloads.
- Use a different key for testing.

To give a key to another server, seal it for that server's recipient key
with `Seal`, or wrap it under a key both have with `KeyWrap`.

## Change keys without logging anyone out

Every token names the key it was made with. Keep the keys you still
accept by their id, and look the id up first:

```js
const keys = new Map([[current.keyId, current], [previous.keyId, previous]]);

const key = keys.get(cb2.Token.peekKeyId(token));
if (!key) throw new Error("unknown key");
const claims = cb2.Token.open(token, key, rules);
```

Issue with the new key, accept both, and drop the old one when the last
token made with it has ended. The id is only a hint until `open`
succeeds: use it to pick a key and for nothing else.

## Keep tokens short-lived

A token stays good until `exp`, even if the person logs out, because the
server does not look anything up. Fifteen minutes is a good start, with a
way to get a new one. Set `max_lifetime` in the rules, in seconds, to
refuse tokens that were given longer.

If a token must work only once, such as a link in an email, give it a
`jti` and the rules a `replay` function that remembers the ids it has
seen. It returns true the first time and false after that. With more than
one server, keep the ids in a store they share, and let its "add if
absent" decide, so that two requests at the same moment cannot both win.

## When a token might be stolen

A stolen token works for whoever holds it. Two things help:

- In a browser, keep it in a cookie marked `HttpOnly`, `Secure` and
  `SameSite`, where scripts cannot read it.
- In an app or between services, tie it to the client. The issuer puts a
  proof key inside the token and gives it to the client, which then proves
  with each request that it has that key. The token alone is refused as
  `missing_proof`. [Tokens tied to a client](SENDER_CONSTRAINT.md) shows
  how.

## When cb2 says no

Every refusal has a name, the same in every language.

| name | what happened | what to do |
|---|---|---|
| `invalid` | not made with this key, or changed on the way | answer 401; cb2 does not say which, on purpose |
| `expired` | its time is over | let the client get a new one |
| `not_yet_valid`, `issued_in_future` | the clocks of two servers differ | fix the clocks, or allow some seconds with `clock_skew` |
| `audience_mismatch`, `issuer_mismatch` | a real token, for or from someone else | check your configuration first |
| `replayed` | used before | refuse it |
| `missing_exp` | the issuer gave it no end | fix the issuer |
| `missing_proof`, `proof_...` | the client did not prove it holds its key | see [Tokens tied to a client](SENDER_CONSTRAINT.md) |
| `rules_incomplete` | your rules name no issuer or audience | a mistake in your code |
| `argument` | a claim, a rule or a key is not acceptable | a mistake in your code |

To the outside, answer the same for all of them, for example 401. Write
the name in your own log, and keep the token out of it.

## The same calls in every language

| | make, shared key | open | sign | verify |
|---|---|---|---|---|
| [JavaScript](../bindings/js/README.md) | `Token.seal(key, claims)` | `Token.open(token, key, rules)` | `Token.sign(key, claims)` | `Token.verify(token, key, rules)` |
| [Python](../bindings/python/README.md) | `Token.seal(key, claims)` | `Token.open(token, key, rules)` | `Token.sign(key, claims)` | `Token.verify(token, key, rules)` |
| [Java](../bindings/java/README.md), [Android](../bindings/android/README.md) | `Token.seal(key, claims)` | `Token.open(key, token, rules)` | `Token.sign(key, claims)` | `Token.verify(key, token, rules)` |
| [Kotlin](../bindings/java/README.md#quick-start-in-kotlin) | `key.sealClaims(claims)` | `key.openClaims(token) { }` | `key.signClaims(claims)` | `key.verifyClaims(token) { }` |
| [C#](../bindings/dotnet/README.md) | `Token.Seal(key, claims)` | `Token.Open(key, token, rules)` | `Token.Sign(key, claims)` | `Token.Verify(key, token, rules)` |
| [Go](../bindings/go/README.md) | `TokenSeal(key, claims, nil)` | `TokenOpen(key, token, rules, nil)` | `TokenSign(key, claims, nil)` | `TokenVerify(key, token, rules, nil)` |
| [Rust](../bindings/rust/README.md) | `token::seal(&key, &claims, b"")` | `token::open(&token, &key, &rules, b"")` | `token::sign(&key, &claims, b"")` | `token::verify(&token, &key, &rules, b"")` |
| [PHP](../bindings/php/README.md) | `Token::seal($key, $claims)` | `Token::open($key, $token, $rules)` | `Token::sign($key, $claims)` | `Token::verify($key, $token, $rules)` |
| [Swift](../bindings/swift/README.md) | `Token.seal(claims, key:)` | `Token.open(token, key:rules:)` | `Token.sign(claims, key:)` | `Token.verify(token, key:rules:)` |
| [Dart](../bindings/dart/README.md), [Flutter](../bindings/flutter/cb2_flutter/README.md) | `Token.seal(key, claims)` | `Token.open(key, token, rules)` | `Token.sign(key, claims)` | `Token.verify(key, token, rules)` |
| [C](../bindings/c/README.md) | `cb2_token_seal` | `cb2_token_open` | `cb2_token_sign` | `cb2_token_verify` |
| [C++](../README.md#quick-start) | `Token::seal(key, claims)` | `Token::open(token, key, rules)` | `Token::sign(key, claims)` | `Token::verify(token, key, rules)` |

Mind the order of the key and the token: it is not the same everywhere.

## With a login provider

If Google, Auth0, Keycloak or another provider signs your users in, its
tokens are JWTs. Your server can exchange them for cb2 tokens, and the rest
of your system sees only cb2. [cb2 with OAuth and JWT](OAUTH.md) shows that
way and two more with examples, and there is a package for servers. Or
[follow a token step by step](https://crdzbird.github.io/cb2/oauth.html).

## Before you go live

- Nobody but its author has reviewed cb2 yet. Read [Security](SECURITY.md)
  and decide whether that is acceptable for what you protect.
- The key comes from a secret store, and you have tried changing it.
- The rules name your real issuer and audience.
- Tokens end after minutes, not months.
- Tokens and keys do not show up in logs, error messages or addresses.
