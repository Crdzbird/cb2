# cb2-oauth for PHP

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

JWTs are read by [firebase/php-jwt](https://github.com/firebase/php-jwt).
What is checked, and in which order, is written in
[cb2 with OAuth and JWT](https://crdzbird.github.io/cb2/docs/oauth.html).
This is a package for servers; a browser or an app only carries the token.
It is version 0.5.0, and nobody but its author has reviewed it.

New to this? [Follow a token step by step](https://crdzbird.github.io/cb2/oauth.html)
in your browser, or read
[one program that does all of this](https://github.com/Crdzbird/cb2/blob/main/oauth/php/examples/bridge.php).
It runs without an account anywhere.

## Install

```sh
pie install crdzbird/cb2
composer require crdzbird/cb2-oauth
```

It needs PHP 8.2 or later and the
[extension cb2](https://github.com/Crdzbird/cb2/blob/main/bindings/php/README.md),
which is the first of the two.

## From a login provider to your services

Your users sign in somewhere else, and your services want a cb2 token. Set it
up once, then it is one call each:

```php
use Cb2\OAuth\{Bridge, Providers};

$bridge = new Bridge(
    issuer: 'https://me.example',
    key: (string) getenv('CB2_KEY'),
    trust: [Providers::keycloak('https://login.example/realms/main', 'my-api')],
    services: ['orders', 'billing'],
    cache: $cache,
);

$token = $bridge->fromJwt($jwt, 'orders');
$claims = $bridge->open($authorization, 'orders');
```

`Providers` has `google`, `auth0`, `entra` and `keycloak` with the settings of
each.

`$cache` keeps the provider's keys between requests; without it PHP would
fetch them for every token. Any PSR-16 cache will do: `Cache::store()` in
Laravel, `new Psr16Cache(new FilesystemAdapter())` in Symfony. What is in it
is trusted, so it must not be one that others can write to.

`fromJwt` and `open` take the token or the whole `Authorization` header. Give
`nonce` with Google: `$bridge->fromJwt($idToken, 'orders', nonce: $nonce)`.

## Change anything on the way

Give a function. It gets the token before it is made, to change in place, and
the claims of the old one:

```php
use Cb2\OAuth\Draft;

$token = $bridge->fromJwt($jwt, 'orders', change: function (Draft $draft, array $old): void {
    $draft->subject = userIdOf($old['email']);
    $draft->scope = ['read'];
    $draft->claims['role'] = 'admin';
});
```

It works the same in `toJwt` and `change`. Given once when you make the
bridge, it sees every token. When the function fails, no token is made and the
caller gets its error.

What it cannot change: who makes the token, for whom it is, and that it ends
when the old one ends. A scope it adds is your word, not the provider's.

## To a partner that wants a JWT

```php
use Cb2\OAuth\SigningKey;

$bridge = new Bridge(
    issuer: 'https://me.example',
    key: (string) getenv('CB2_KEY'),
    services: ['orders'],
    partners: ['https://partner.example'],
    signing: new SigningKey((string) getenv('PARTNER_PEM'), '2026-12', 'ES256'),
);
$jwt = $bridge->toJwt($token, 'https://partner.example');
```

The partner checks it with your public key, which is `$bridge->jwks()`. Serve
that as JSON. Make the key pair for this alone.

## When something is refused

An `OAuthException` has `status()`, which is 401, 403, 503 or 400, for your
answer, and `reason` for your log. Say no more than the status to the client.

`answer` is all of this as a token endpoint (RFC 8693), and `introspect` tells
a service without a key whether a token is good (RFC 7662).

## The parts, one by one

`Bridge` is made of parts that also work alone, for what it leaves out: an
`Exchange`, `AccessTokens` and a `HandOut`.

### Way 1: exchange the provider's JWT

```php
use Cb2\LocalKey;
use Cb2\OAuth\{AccessTokens, Exchange, JwtIssuer, JwtVerifier, Keys};

$provider = new JwtIssuer(
    issuer: 'https://login.example/realms/main',
    audience: 'my-api',
    algorithms: ['RS256'],
    jwksUri: 'https://login.example/realms/main/protocol/openid-connect/certs',
    type: 'JWT',
);
$tokens = new AccessTokens('https://me.example', Keys::shared(LocalKey::fromPaserk((string) getenv('CB2_KEY'))));
$exchange = new Exchange(new JwtVerifier([$provider], $cache), $tokens, ['orders', 'billing']);

$issued = $exchange->exchange($jwt, 'orders');
```

`type` is the `typ` in the header of the provider's access tokens. Leave it
out when that is `at+jwt`, which is safer; many providers still write `JWT`.
`audience` has to be the name of your service at the provider. If it is the
id of a client, an ID token could pass for an access token.

The service then opens the cb2 token:

```php
$claims = $tokens->verify($issued->token, 'orders', scope: 'read');
```

With two providers each needs a name of its own or `subject`, so that a user of
one cannot become a user of the other.

#### Signing in with Google

Google's access tokens are not JWTs. Its ID token is, and it names your
client:

```php
use Cb2\OAuth\Kind;

$google = new JwtIssuer(
    issuer: 'https://accounts.google.com',
    audience: '1234.apps.googleusercontent.com',
    algorithms: ['RS256'],
    jwksUri: 'https://www.googleapis.com/oauth2/v3/certs',
    accepts: Kind::IdToken,
    scopes: ['read'],
);
$signIn = new Exchange(new JwtVerifier([$google], $cache), $tokens, ['orders']);
$session = $signIn->exchange($idToken, 'orders', nonce: $nonceOfThisLogin);
```

### Way 2: issue cb2 from your login server

```php
$issued = $tokens->issue(subject: 'user-1', clientId: 'web', audience: 'orders', scope: 'read');
```

A service without the key asks your server. `Introspection` makes the answer;
authenticate the service first and give its name as the audience:

```php
use Cb2\OAuth\Introspection;

$answer = (new Introspection($tokens))->answer($issued->token, audience: 'orders');
```

With signing pairs (`Keys::signing`) services can check tokens alone. Serve
`Keys::list($pair)` as JSON, and in the service:

```php
$tokens = new AccessTokens('https://me.example', Keys::at('https://me.example/cb2-keys', $cache));
```

### Way 3: hand out a JWT

```php
use Cb2\OAuth\{HandOut, Service, Signing};

$handOut = new HandOut(
    $tokens,
    accepts: ['orders'],
    signing: new Signing('https://me.example', $privateKey, keyId: '2026-12', algorithm: 'ES256'),
    audiences: ['https://partner.example' => new Service(scopes: ['read'], lifetime: 120)],
);
$jwt = $handOut->exchange($cb2Token, 'https://partner.example')->token;
```

### At a token endpoint

`TokenEndpoint` takes the body of an RFC 8693 request, after you
authenticated the client, and gives the status and the JSON of the answer:

```php
use Cb2\OAuth\TokenEndpoint;

$answer = (new TokenEndpoint($exchange, $handOut))->answer((string) file_get_contents('php://input'));
if ($answer->refusal !== null) {
    error_log("exchange refused: {$answer->refusal->reason}");
}
http_response_code($answer->status);
header('Content-Type: application/json');
header('Cache-Control: no-store');
echo json_encode($answer->body);
```

## Refusals

Everything throws an `OAuthException`. `error` is what to answer; `reason`
says which check failed and belongs in your log. `temporarily_unavailable`
means that the provider's keys could not be fetched.

The algorithms are those of firebase/php-jwt: RS256, RS384, RS512, ES256,
ES384, EdDSA, and PS256 with the package `phpseclib/phpseclib`. A provider
that signs with another one cannot be named.

## Licence

MIT
