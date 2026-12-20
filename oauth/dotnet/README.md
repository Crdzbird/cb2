# Cb2.OAuth for .NET

Use [cb2](https://crdzbird.github.io/cb2/) tokens where OAuth and JWT are in
play, and keep the login provider and the JWT library you have. There are
three ways, and each works without the others:

| way | use it when |
|---|---|
| `Exchange` | someone else signs your users in: their JWT becomes your cb2 token |
| `AccessTokens`, `Introspection` | you run the login server and it issues cb2 |
| `HandOut` | an outside service wants a JWT: your cb2 token becomes one |

JWTs are read by
[Microsoft.IdentityModel.JsonWebTokens](https://www.nuget.org/packages/Microsoft.IdentityModel.JsonWebTokens).
What is checked, and in which order, is written in
[cb2 with OAuth and JWT](https://crdzbird.github.io/cb2/docs/oauth.html).
This is a package for servers; a browser or an app only carries the token.
It is version 0.5.0, and nobody but its author has reviewed it.

New to this? [Follow a token step by step](https://crdzbird.github.io/cb2/oauth.html)
in your browser, or read
[one program that shows all three ways](https://github.com/Crdzbird/cb2/blob/main/oauth/dotnet/examples/ThreeWays/Program.cs).
It runs without an account anywhere.

## Install

    dotnet add package Cb2.OAuth

It needs .NET 8 or later and is on nuget.org from version 0.5.0 on.

## Way 1: exchange the provider's JWT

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

With two providers each needs `Subject`, so that a user of one cannot become
a user of the other: `Subject = claims => "google|" + claims["sub"]`.

### Signing in with Google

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

## Way 2: issue cb2 from your login server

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

## Way 3: hand out a JWT

```csharp
var signing = new SigningCredentials(new ECDsaSecurityKey(key) { KeyId = "2026-12" }, "ES256");
var handOut = new HandOut(tokens, ["orders"], "https://me.example", signing, new Dictionary<string, Service>
{
    ["https://partner.example"] = new() { Scopes = ["read"], Lifetime = TimeSpan.FromMinutes(2) },
});
var jwt = (await handOut.ExchangeAsync(cb2Token, "https://partner.example")).Token;
```

## At a token endpoint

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
