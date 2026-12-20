# Moving from JWT

How to replace JWT with cb2 between services you run, without logging
anyone out. If the tokens come from or go to someone else, such as a login
provider, an API gateway or OAuth clients, keep JWT there and use
[both together](OAUTH.md): your server exchanges their JWT for your own cb2
token where requests enter your system.

## What replaces what

| with JWT | with cb2 |
|---|---|
| HS256 with a shared secret | `cb2.local`, which also encrypts the claims |
| RS256, ES256 or EdDSA with a key pair | `cb2.public` |
| `alg` in the header, pinned by the verifier | nothing; the kind of token decides |
| `kid`, matched by your code | the key id, put in by cb2 and checked when the token is opened |
| `exp: 1766253600` | `exp: "2026-12-20T18:00:00Z"` |
| checking `iss` and `aud` yourself | required in the rules |
| JWKS, a published list of keys | none; publish the `kcb2.public.` text of your key yourself |
| DPoP | holder proofs, in [Tokens tied to a client](SENDER_CONSTRAINT.md) |
| `aud` as a list | one audience; issue one token for each service |

Do not reuse a JWT secret as a cb2 key. Make new keys.

## Check the size first

| for the same seven claims | characters |
|---|---:|
| JWT, HS256 | 285 |
| `cb2.local` | 430 |
| `cb3.local`, experimental | 224 |
| JWT, EdDSA or ES256 | 328 |
| `cb2.public` | 4,843 |

A `cb2.public` token does not fit a cookie. Where a JWT signed with a key
pair travels in a cookie today, use `cb2.local` if your servers can share a
key, or stay with JWT.

## The move, step by step

1. **Teach every service to accept both.** A JWT begins with `eyJ` and a
   cb2 token with `cb2.`, so the first characters decide:

   ```js
   function authenticate(token) {
       if (token.startsWith("cb2.local.")) {
           const key = keys.get(cb2.Token.peekKeyId(token));
           if (!key) throw new Error("unknown key");
           return cb2.Token.open(token, key, { issuer: ISSUER, audience: "api" });
       }
       return verifyJwt(token);
   }
   ```

   Never try one format and fall back to the other on failure.
2. **Wait until that runs everywhere.** A service that does not know cb2
   yet refuses the new tokens.
3. **Issue cb2 tokens.** Change the times to text:
   `new Date(exp * 1000).toISOString()`.
4. **Wait for the last JWT to end.** That takes as long as your longest
   `exp`.
5. **Remove the JWT code and its keys.**

To go back at any point before the last step, issue JWT again: every
service still accepts it.

## What your code will notice

- `exp`, `nbf` and `iat` are text, not numbers. A number is refused when
  the token is made.
- A token without `exp` is refused unless the rules say otherwise.
- There is no way to read the claims without checking the token. Code that
  decoded a JWT without verifying it has to open it, or ask the server.
- Claims of `cb2.local` are encrypted, so a browser cannot read them. Send
  what the page needs to know in the response instead.
- Errors have names such as `expired` and `invalid`. The
  [guide](GUIDE.md#when-cb2-says-no) lists them.
