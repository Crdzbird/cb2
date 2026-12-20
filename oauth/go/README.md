# cb2oauth for Go

Use [cb2](https://crdzbird.github.io/cb2/) tokens where OAuth and JWT are in
play, and keep the login provider and the JWT library you have. One
object, `Bridge`, does it in both directions:

| call | what it does |
|---|---|
| `FromJWT` | the JWT of a login provider becomes your cb2 token |
| `ToJWT` | your cb2 token becomes a JWT for an outside partner |
| `Open` | gives a service the claims of a token, or refuses it |
| `Issue` | makes a cb2 token when you signed the user in yourself |
| `Change` | a cb2 token becomes another one, for another service for example |

Any token can be [changed on the way](#change-anything-on-the-way).

JWTs are checked with [golang-jwt](https://github.com/golang-jwt/jwt). What
is checked, and in which order, is written in
[cb2 with OAuth and JWT](https://crdzbird.github.io/cb2/docs/oauth.html).
This is a package for servers; a browser or an app only carries the token.
Nobody but its author has reviewed it.

New to this? [Follow a token step by step](https://crdzbird.github.io/cb2/oauth.html)
in your browser, or read
[one program that does all of this](https://github.com/Crdzbird/cb2/blob/main/oauth/go/examples/bridge/main.go).
It runs without an account anywhere.

## Install

    go get github.com/Crdzbird/cb2/oauth/go

```go
import (
	cb2 "github.com/Crdzbird/cb2/bindings/go"
	cb2oauth "github.com/Crdzbird/cb2/oauth/go"
)
```

The first version is 0.5.0. It needs Go 1.25 or later and, like the package
it builds on, cgo.

## From a login provider to your services

Your users sign in somewhere else, and your services want a cb2 token. Set it
up once, then it is one call each:

```go
bridge, err := cb2oauth.NewBridge(cb2oauth.Settings{
	Issuer:   "https://me.example",
	Keys:     []string{os.Getenv("CB2_KEY")},
	Trust:    []cb2oauth.JWTIssuer{cb2oauth.Keycloak("https://login.example/realms/main", "my-api")},
	Services: cb2oauth.Services("orders", "billing"),
})

token, err := bridge.FromJWT(ctx, jwt, "orders")
claims, err := bridge.Open(ctx, r.Header.Get("Authorization"), "orders")
```

`Google`, `Auth0`, `Entra` and `Keycloak` know the settings of each. `FromJWT`
and `Open` take the token or the whole `Authorization` header. With Google
give the nonce of the login: `cb2oauth.Options{Checks:
cb2oauth.JWTChecks{Nonce: nonce}}`.

## Change anything on the way

Give a function. It gets the token before it is made, to change in place, and
the claims of the old one:

```go
mine := func(ctx context.Context, draft *cb2oauth.Draft, old map[string]any) (err error) {
	draft.Subject, err = userIDOf(ctx, old["email"])
	draft.Scope = []string{"read"}
	draft.Claims["role"] = "admin"
	return err
}
token, err := bridge.FromJWT(ctx, jwt, "orders", cb2oauth.Options{Change: mine})
```

It works the same in `ToJWT` and `Change`. Given once when you make the
bridge, it sees every token. When the function fails, no token is made and the
caller gets its error.

What it cannot change: who makes the token, for whom it is, and that it ends
when the old one ends. A scope it adds is your word, not the provider's.

## To a partner that wants a JWT

```go
bridge, err := cb2oauth.NewBridge(cb2oauth.Settings{
	Issuer:   "https://me.example",
	Keys:     []string{os.Getenv("CB2_KEY")},
	Services: cb2oauth.Services("orders"),
	Partners: cb2oauth.Services("https://partner.example"),
	Signing:  cb2oauth.Signing{Key: os.Getenv("PARTNER_PEM"), KeyID: "2026-12", Algorithm: "ES256"},
})
jwt, err := bridge.ToJWT(ctx, token, "https://partner.example")
```

The partner checks it with your public key, which is `bridge.JWKS()`. Serve
that as JSON. Make the key pair for this alone.

## When something is refused

A refusal is an `*Error` with `Status()`, which is 401, 403, 503 or 400, for
your answer, and `Reason` for your log. Say no more than the status to the
client.

`Answer` is all of this as a token endpoint (RFC 8693), and `Introspect` tells
a service without a key whether a token is good (RFC 7662).

## The parts, one by one

`Bridge` is made of parts that also work alone, for what it leaves out: an
`Exchange`, `AccessTokens` and a `HandOut`.

### Way 1: exchange the provider's JWT

```go
jwts, err := cb2oauth.NewJWTVerifier(cb2oauth.JWTIssuer{
	Issuer:     "https://login.example/realms/main",
	Audience:   "my-api",
	Algorithms: []string{"RS256"},
	KeysAt:     "https://login.example/realms/main/protocol/openid-connect/certs",
	Type:       "JWT",
})
key, err := cb2.LocalKeyFromPaserk(os.Getenv("CB2_KEY"))
keys, err := cb2oauth.SharedKeys(key)
tokens, err := cb2oauth.NewAccessTokens("https://me.example", keys)
exchange, err := cb2oauth.NewExchange(jwts, tokens, cb2oauth.Services("orders", "billing"))

issued, err := exchange.Exchange(ctx, jwt, "orders", "", cb2oauth.JWTChecks{})
```

`Type` is the `typ` in the header of the provider's access tokens. Leave it
out when that is `at+jwt`, which is safer; many providers still write `JWT`.
`Audience` has to be the name of your service at the provider. If it is the
id of a client, an ID token could pass for an access token.

The service then opens the cb2 token:

```go
claims, err := tokens.Verify(ctx, issued.Token, cb2oauth.Expect{Audience: "orders", Scope: "read"})
```

With two providers each needs a name of its own or `Subject`, so that a user of
one cannot become a user of the other.

#### Signing in with Google

Google's access tokens are not JWTs. Its ID token is, and it names your
client:

```go
google := cb2oauth.JWTIssuer{
	Issuer:     "https://accounts.google.com",
	Audience:   "1234.apps.googleusercontent.com",
	Algorithms: []string{"RS256"},
	KeysAt:     "https://www.googleapis.com/oauth2/v3/certs",
	Accepts:    cb2oauth.IDToken,
	Scopes:     func(map[string]any) []string { return []string{"read"} },
}
```

Give the nonce of the login as `JWTChecks{Nonce: nonce}`.

### Way 2: issue cb2 from your login server

```go
issued, err := tokens.Issue(cb2oauth.Grant{
	Subject: "user-1", ClientID: "web", Audience: "orders", Scope: "read",
})
```

A service without the key asks your server. `Introspect` makes the answer;
authenticate the service first and give its name:

```go
answer, err := cb2oauth.Introspect(ctx, tokens, r.FormValue("token"), "orders")
```

With `SigningKeys` services can check tokens alone. Serve
`KeyList(signer)` as JSON, and in the service use
`KeysAt("https://me.example/cb2-keys")`.

### Way 3: hand out a JWT

```go
handOut, err := cb2oauth.NewHandOut(tokens, []string{"orders"},
	cb2oauth.Signing{Issuer: "https://me.example", Key: private, KeyID: "2026-12", Algorithm: "ES256"},
	map[string]cb2oauth.Service{"https://partner.example": {Scopes: []string{"read"}, Lifetime: 2 * time.Minute}})
issued, err := handOut.Exchange(ctx, token, "https://partner.example", "", cb2.Rules{})
```

### At a token endpoint

`TokenEndpoint` takes the form of an RFC 8693 request, after you
authenticated the client, and gives the status and the body of the answer:

```go
endpoint := cb2oauth.TokenEndpoint{Exchange: exchange, HandOut: handOut}
answer, err := endpoint.Answer(r.Context(), r.PostForm, "")
if answer.Refusal != nil {
	slog.Info("exchange refused", "reason", answer.Refusal.Reason)
}
```

## Refusals

A refusal is an `*Error`. `Code` is what to answer; `Reason` says which check
failed and belongs in your log. `temporarily_unavailable` means that the
provider's keys could not be fetched. Any other error is a mistake in the
call.

## Licence

MIT
