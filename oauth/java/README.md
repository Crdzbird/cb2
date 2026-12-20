# cb2-oauth for Java and Kotlin

Use [cb2](https://crdzbird.github.io/cb2/) tokens where OAuth and JWT are in
play, and keep the login provider and the JWT library you have. One
object, `Bridge`, does it in both directions:

| call | what it does |
|---|---|
| `fromJwt` | the JWT of a login provider becomes your cb2 token |
| `toJwt` | your cb2 token becomes a JWT for an outside partner |
| `open` | gives a service the claims of a token, or refuses it |
| `issue` | makes a cb2 token when you signed the user in yourself |
| `change` | a cb2 token becomes another one, for another service for example |

Any token can be [changed on the way](#change-anything-on-the-way).

JWTs are read by [Nimbus JOSE+JWT](https://connect2id.com/products/nimbus-jose-jwt).
What is checked, and in which order, is written in
[cb2 with OAuth and JWT](https://crdzbird.github.io/cb2/docs/oauth.html).
This is a library for servers; a browser or an app only carries the token.
It is version 0.5.0, and nobody but its author has reviewed it.

New to this? [Follow a token step by step](https://crdzbird.github.io/cb2/oauth.html)
in your browser, or read
[one program that does all of this](https://github.com/Crdzbird/cb2/blob/main/oauth/java/src/example/java/BridgeExample.java).
It runs without an account anywhere.

## Install

    implementation("io.github.crdzbird:cb2-oauth:0.5.0")

It needs Java 17 or later and is on Maven Central from version 0.5.0 on.

## From a login provider to your services

Your users sign in somewhere else, and your services want a cb2 token. Set it
up once, then it is one call each:

```java
Bridge bridge = Bridge.builder("https://me.example")
        .key(System.getenv("CB2_KEY"))
        .trust(Providers.keycloak("https://login.example/realms/main", "my-api"))
        .services("orders", "billing")
        .build();

String token = bridge.fromJwt(jwt, "orders");
Map<String, Object> claims = bridge.open(request.getHeader("Authorization"), "orders");
```

`Providers` has `google`, `auth0`, `entra` and `keycloak` with the settings of
each. `privateKey` is a `JWK` of Nimbus with a key id. In Kotlin the same
calls work as they are. `fromJwt` and `open` take the token or the whole
`Authorization` header. With Google give the nonce of the login: `new
Options().checks(JwtChecks.none().nonce(nonce))`.

## Change anything on the way

Give a function. It gets the token before it is made, to change in place, and
the claims of the old one:

```java
String token = bridge.fromJwt(jwt, "orders", new Options().change((draft, old) ->
        draft.subject(userIdOf(old.get("email"))).scope(List.of("read")).claim("role", "admin")));
```

It works the same in `toJwt` and `change`. Given once when you make the
bridge, it sees every token. When the function fails, no token is made and the
caller gets its error.

What it cannot change: who makes the token, for whom it is, and that it ends
when the old one ends. A scope it adds is your word, not the provider's.

## To a partner that wants a JWT

```java
Bridge bridge = Bridge.builder("https://me.example")
        .key(System.getenv("CB2_KEY"))
        .services("orders")
        .partners(privateKey, JWSAlgorithm.ES256, "https://partner.example")
        .build();
String jwt = bridge.toJwt(token, "https://partner.example");
```

The partner checks it with your public key, which is `bridge.jwks()`. Serve
that as JSON. Make the key pair for this alone.

## When something is refused

An `OAuthException` has `status()`, which is 401, 403, 503 or 400, for your
answer, and `reason()` for your log. Say no more than the status to the
client.

`answer` is all of this as a token endpoint (RFC 8693), and `introspect` tells
a service without a key whether a token is good (RFC 7662).

## The parts, one by one

`Bridge` is made of parts that also work alone, for what it leaves out: an
`Exchange`, `AccessTokens` and a `HandOut`.

### Way 1: exchange the provider's JWT

```java
JwtVerifier jwts = new JwtVerifier(
        JwtIssuer.accessTokens("https://login.example/realms/main", "my-api")
                .algorithms("RS256")
                .keysAt(URI.create("https://login.example/realms/main/protocol/openid-connect/certs"))
                .type("JWT"));
AccessTokens tokens = new AccessTokens("https://me.example",
        AccessKeys.shared(LocalKey.fromPaserk(System.getenv("CB2_KEY"))));
Exchange exchange = new Exchange(jwts, tokens, Service.named("orders", "billing"));

Issued issued = exchange.exchange(jwt, "orders");
```

The same in Kotlin:

```kotlin
val jwts = JwtVerifier(
    JwtIssuer.accessTokens("https://login.example/realms/main", "my-api")
        .algorithms("RS256")
        .keysAt(URI("https://login.example/realms/main/protocol/openid-connect/certs"))
        .type("JWT"),
)
val tokens = AccessTokens("https://me.example", AccessKeys.shared(LocalKey.fromPaserk(System.getenv("CB2_KEY"))))
val issued = Exchange(jwts, tokens, Service.named("orders", "billing")).exchange(jwt, "orders")
```

`type` is the `typ` in the header of the provider's access tokens. Leave it
out when that is `at+jwt`, which is safer; many providers still write `JWT`.
The second argument of `accessTokens` is the name of your service at the
provider. If it is the id of a client, an ID token could pass for an access
token.

The service then opens the cb2 token:

```java
Map<String, Object> claims = tokens.verify(issued.token(), "orders");
```

With two providers each needs a name of its own or `subject`, so that a user of
one cannot become a user of the other.

#### Signing in with Google

Google's access tokens are not JWTs. Its ID token is, and it names your
client:

```java
JwtIssuer google = JwtIssuer.idTokens("https://accounts.google.com", "1234.apps.googleusercontent.com")
        .algorithms("RS256")
        .keysAt(URI.create("https://www.googleapis.com/oauth2/v3/certs"))
        .scopes("read");
Issued session = new Exchange(new JwtVerifier(google), tokens, Service.named("orders"))
        .exchange(idToken, "orders", null, JwtChecks.none().nonce(nonceOfThisLogin));
```

### Way 2: issue cb2 from your login server

```java
Issued issued = tokens.issue(new Grant("user-1", "web", "orders").scope("read"));
```

A service without the key asks your server. `Introspection.answer` gives the
members of the answer; authenticate the service first and give its name:

```java
Map<String, Object> answer = Introspection.answer(tokens, token, "orders");
```

With a signing pair services can check tokens alone. Serve
`AccessKeys.publish(signer)` as JSON, and in the service:

```java
AccessTokens tokens = new AccessTokens("https://me.example",
        AccessKeys.at(URI.create("https://me.example/cb2-keys")));
```

### Way 3: hand out a JWT

```java
HandOut handOut = new HandOut(tokens, List.of("orders"),
        new Signing("https://me.example", privateKey, JWSAlgorithm.ES256),
        Map.of("https://partner.example", new Service(Set.of("read"), 120L)));
String jwt = handOut.exchange(cb2Token, "https://partner.example", null, new Rules()).token();
```

`privateKey` is a `JWK` of Nimbus with a key id.

### At a token endpoint

`TokenEndpoint` takes the body of an RFC 8693 request, after you
authenticated the client, and gives the status and the JSON of the answer:

```java
TokenEndpoint.Answer answer = new TokenEndpoint(exchange, handOut).answer(body, null);
if (answer.refusal() != null) {
    log.info("exchange refused: {}", answer.refusal().reason());
}
```

## Refusals

Everything throws an `OAuthException`. `code()` is what to answer;
`reason()` says which check failed and belongs in your log.
`temporarily_unavailable` means that the provider's keys could not be
fetched. `EdDSA` needs `com.google.crypto.tink:tink` beside this library.

## Licence

MIT
