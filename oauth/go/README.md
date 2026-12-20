# cb2oauth for Go

Use [cb2](https://crdzbird.github.io/cb2/) tokens where OAuth and JWT are in
play, and keep the login provider and the JWT library you have. There are
three ways, and each works without the others:

| way | use it when |
|---|---|
| `Exchange` | someone else signs your users in: their JWT becomes your cb2 token |
| `AccessTokens`, `Introspect`, `KeyList` | you run the login server and it issues cb2 |
| `HandOut` | an outside service wants a JWT: your cb2 token becomes one |

JWTs are checked with [golang-jwt](https://github.com/golang-jwt/jwt). What
is checked, and in which order, is written in
[cb2 with OAuth and JWT](https://crdzbird.github.io/cb2/docs/oauth.html).
This is a package for servers; a browser or an app only carries the token.
Nobody but its author has reviewed it.

New to this? [Follow a token step by step](https://crdzbird.github.io/cb2/oauth.html)
in your browser, or read
[one program that shows all three ways](https://github.com/Crdzbird/cb2/blob/main/oauth/go/examples/threeways/main.go).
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

## Way 1: exchange the provider's JWT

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

With two providers each needs `Subject`, so that a user of one cannot become
a user of the other.

### Signing in with Google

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

## Way 2: issue cb2 from your login server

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

## Way 3: hand out a JWT

```go
handOut, err := cb2oauth.NewHandOut(tokens, []string{"orders"},
	cb2oauth.Signing{Issuer: "https://me.example", Key: private, KeyID: "2026-12", Algorithm: "ES256"},
	map[string]cb2oauth.Service{"https://partner.example": {Scopes: []string{"read"}, Lifetime: 2 * time.Minute}})
issued, err := handOut.Exchange(ctx, token, "https://partner.example", "", cb2.Rules{})
```

## At a token endpoint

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
