# Cb2.OAuth for .NET

Use [cb2](https://crdzbird.github.io/cb2/) tokens where OAuth and JWT are in
play, and keep the login provider and the JWT library you have. One
object, `Bridge`, does it in both directions:

| call | what it does |
|---|---|
| `FromJwtAsync` | the JWT of a login provider becomes your cb2 token |
| `ToJwtAsync` | your cb2 token becomes a JWT for an outside partner |
| `OpenAsync` | gives a service the claims of a token, or refuses it |
| `IssueAsync` | makes a cb2 token when you signed the user in yourself |
| `ChangeAsync` | a cb2 token becomes another one, for another service for example |

Any token can be [changed on the way](#change-anything-on-the-way).

JWTs are read by
[Microsoft.IdentityModel.JsonWebTokens](https://www.nuget.org/packages/Microsoft.IdentityModel.JsonWebTokens).
What is checked, and in which order, is written in
[cb2 with OAuth and JWT](https://crdzbird.github.io/cb2/docs/oauth.html).
This is a package for servers; a browser or an app only carries the token.
It is version 0.5.0, and nobody but its author has reviewed it.

New to this? [Follow a token step by step](https://crdzbird.github.io/cb2/oauth.html)
in your browser, or read
[one program that does all of this](https://github.com/Crdzbird/cb2/blob/main/oauth/dotnet/examples/BridgeExample/Program.cs).
It runs without an account anywhere.

## Install

    dotnet add package Cb2.OAuth

It needs .NET 8 or later and is on nuget.org from version 0.5.0 on.

## From a login provider to your services

Your users sign in somewhere else, and your services want a cb2 token. Set it
up once, then it is one call each:

```csharp
var bridge = new BridgeBuilder("https://me.example")
    .Key(configuration["Cb2Key"]!)
    .Trust(Providers.Keycloak("https://login.example/realms/main", "my-api"))
    .Services("orders", "billing")
    .Build();

var token = await bridge.FromJwtAsync(jwt, "orders");
var claims = await bridge.OpenAsync(Request.Headers.Authorization, "orders");
```

`Providers` has `Google`, `Auth0`, `Entra` and `Keycloak` with the settings of
each. `FromJwtAsync` and `OpenAsync` take the token or the whole
`Authorization` header. With Google give the nonce of the login: `new
CallOptions { Checks = new() { Nonce = nonce } }`.

## Change anything on the way

Give a function. It gets the token before it is made, to change in place, and
the claims of the old one:

```csharp
var token = await bridge.FromJwtAsync(jwt, "orders", new CallOptions().Change(async (draft, old) =>
{
    draft.Subject = await UserIdOfAsync((string)old["email"]!);
    draft.Scope = ["read"];
    draft.Claims["role"] = "admin";
}));
```

It works the same in `ToJwtAsync` and `ChangeAsync`. Given once when you make
the bridge, it sees every token. When the function fails, no token is made and
the caller gets its error.

What it cannot change: who makes the token, for whom it is, and that it ends
when the old one ends. A scope it adds is your word, not the provider's.

## To a partner that wants a JWT

```csharp
var signing = new SigningCredentials(new ECDsaSecurityKey(key) { KeyId = "2026-12" }, "ES256");
var bridge = new BridgeBuilder("https://me.example")
    .Key(configuration["Cb2Key"]!)
    .Services("orders")
    .Partners(signing, "https://partner.example")
    .Build();
var jwt = await bridge.ToJwtAsync(token, "https://partner.example");
```

The partner checks it with your public key, which is `bridge.Jwks()`. Serve
that as JSON. Make the key pair for this alone.

## When something is refused

An `OAuthException` has `Status`, which is 401, 403, 503 or 400, for your
answer, and `Reason` for your log. Say no more than the status to the client.

`AnswerAsync` is all of this as a token endpoint (RFC 8693), and
`IntrospectAsync` tells a service without a key whether a token is good (RFC
7662).

## The parts, one by one

`Bridge` is made of parts that also work alone, for what it leaves out: an
`Exchange`, `AccessTokens` and a `HandOut`.

### Way 1: exchange the provider's JWT

```csharp
var jwts = new JwtVerifier([new()
{
    Issuer = "https://login.example/realms/main",
    Audience = "my-api",
    Algorithms = ["RS256"],
    KeysAt = new Uri("https://login.example/realms/main/protocol/openid-connect/certs"),
    Type = "JWT",
}]);
var tokens = new AccessTokens("https://me.example", AccessKeys.Shared(LocalKey.FromPaserk(secret)));
var exchange = new Exchange(jwts, tokens, Service.Named("orders", "billing"));

var issued = await exchange.ExchangeAsync(jwt, "orders");
```

`Type` is the `typ` in the header of the provider's access tokens. Leave it
out when that is `at+jwt`, which is safer; many providers still write `JWT`,
Microsoft Entra among them. `Audience` has to be the name of your service at
the provider. If it is the id of a client, an ID token could pass for an
access token.

The service then opens the cb2 token:

```csharp
var claims = await tokens.VerifyAsync(issued.Token, "orders", scope: "read");
```

With two providers each needs a name of its own or `Subject`, so that a user of
one cannot become a user of the other.

#### Signing in with Google

Google's access tokens are not JWTs. Its ID token is, and it names your
client:

```csharp
var google = new JwtIssuer
{
    Issuer = "https://accounts.google.com",
    Audience = "1234.apps.googleusercontent.com",
    Algorithms = ["RS256"],
    KeysAt = new Uri("https://www.googleapis.com/oauth2/v3/certs"),
    Accepts = JwtKind.IdToken,
    Scopes = _ => ["read"],
};
var session = await new Exchange(new JwtVerifier([google]), tokens, Service.Named("orders"))
    .ExchangeAsync(idToken, "orders", checks: new() { Nonce = nonceOfThisLogin });
```

### Way 2: issue cb2 from your login server

```csharp
var issued = tokens.Issue(new Grant("user-1", "web", "orders") { Scope = "read" });
```

A service without the key asks your server. `Introspection` makes the
answer; authenticate the service first and give its name:

```csharp
JsonObject answer = await Introspection.AnswerAsync(tokens, token, "orders");
```

With a signing pair services can check tokens alone. Serve
`AccessKeys.Publish(signer)` as JSON, and in the service:

```csharp
var tokens = new AccessTokens("https://me.example", AccessKeys.At(new Uri("https://me.example/cb2-keys")));
```

### Way 3: hand out a JWT

```csharp
var signing = new SigningCredentials(new ECDsaSecurityKey(key) { KeyId = "2026-12" }, "ES256");
var handOut = new HandOut(tokens, ["orders"], "https://me.example", signing, new Dictionary<string, Service>
{
    ["https://partner.example"] = new() { Scopes = ["read"], Lifetime = TimeSpan.FromMinutes(2) },
});
var jwt = (await handOut.ExchangeAsync(cb2Token, "https://partner.example")).Token;
```

### At a token endpoint

`TokenEndpoint` takes the parameters of an RFC 8693 request, after you
authenticated the client, and gives the status and the JSON of the answer:

```csharp
var answer = await new TokenEndpoint(exchange, handOut).AnswerAsync(
    form.SelectMany(field => field.Value.Select(value => KeyValuePair.Create(field.Key, value!))));
if (answer.Refusal is { } refusal) logger.LogInformation("exchange refused: {Reason}", refusal.Reason);
```

## Refusals

Everything throws an `OAuthException`. `Code` is what to answer; `Reason`
says which check failed and belongs in your log. `temporarily_unavailable`
means that the provider's keys could not be fetched. The JWT library has no
EdDSA, so it cannot be named as an algorithm here.

## Licence

MIT
