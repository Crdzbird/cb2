# cb2-oauth for PHP

Use [cb2](https://crdzbird.github.io/cb2/) tokens where OAuth and JWT are in
play, and keep the login provider and the JWT library you have. There are
three ways, and each works without the others:

| way | use it when |
|---|---|
| `Exchange` | someone else signs your users in: their JWT becomes your cb2 token |
| `AccessTokens`, `Introspection`, `Keys::list` | you run the login server and it issues cb2 |
| `HandOut` | an outside service wants a JWT: your cb2 token becomes one |

JWTs are read by [firebase/php-jwt](https://github.com/firebase/php-jwt).
What is checked, and in which order, is written in
[cb2 with OAuth and JWT](https://crdzbird.github.io/cb2/docs/oauth.html).
This is a package for servers; a browser or an app only carries the token.
It is version 0.5.0, and nobody but its author has reviewed it.

New to this? [Follow a token step by step](https://crdzbird.github.io/cb2/oauth.html)
in your browser, or read
[one program that shows all three ways](https://github.com/Crdzbird/cb2/blob/main/oauth/php/examples/three_ways.php).
It runs without an account anywhere.

## Install

```sh
pie install crdzbird/cb2
composer require crdzbird/cb2-oauth
```

It needs PHP 8.2 or later and the
[extension cb2](https://github.com/Crdzbird/cb2/blob/main/bindings/php/README.md),
which is the first of the two.

## Way 1: exchange the provider's JWT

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

`$cache` keeps the provider's keys between requests; without it PHP would
fetch them for every token. Any PSR-16 cache will do: `Cache::store()` in
Laravel, `new Psr16Cache(new FilesystemAdapter())` in Symfony. What is in it
is trusted, so it must not be one that others can write to.

`type` is the `typ` in the header of the provider's access tokens. Leave it
out when that is `at+jwt`, which is safer; many providers still write `JWT`.
`audience` has to be the name of your service at the provider. If it is the
id of a client, an ID token could pass for an access token.

The service then opens the cb2 token:

```php
$claims = $tokens->verify($issued->token, 'orders', scope: 'read');
```

With two providers each needs `subject`, so that a user of one cannot become
a user of the other: `subject: fn(array $claims) => 'google|' . $claims['sub']`.

### Signing in with Google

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

## Way 2: issue cb2 from your login server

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

## Way 3: hand out a JWT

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

## At a token endpoint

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
