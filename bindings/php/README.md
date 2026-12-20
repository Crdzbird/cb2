# cb2 for PHP

Tokens that carry claims, like a JWT, with the checks built in and
signatures that hold against quantum computers. This is the PHP extension of
[cb2](https://crdzbird.github.io/cb2/): typed classes over the engine, a C
library that is inside the extension.

- Shared-key tokens (`cb2.local`) are encrypted: only holders of the key can
  read them.
- Signed tokens (`cb2.public`) carry an Ed25519 and an ML-DSA-65 signature,
  and both must verify.
- Opening a token always checks its end, issuer and audience. There is no way
  to get the claims of a token that was refused.

cb2 is version 0.5.0, and nobody but its author has reviewed it yet.

## Install

With [PIE](https://github.com/php/pie), the installer for extensions of the
PHP Foundation:

```sh
pie install crdzbird/cb2
```

That works from version 0.5.0 on. PIE fetches the package from the release on
GitHub, compiles the few files of the extension against your PHP and enables
it. The engine is in the package, compiled already. PIE asks for a C
compiler, `make`, `autoconf` and `libtool`.

| platform | needs |
|---|---|
| PHP | 8.2 to 8.6, with or without thread safety |
| Linux, x86_64 and arm64 | glibc 2.28 or later |
| macOS, arm64 and x86_64 | macOS 11 or later |

A project that needs the extension says so in its `composer.json` with
`"ext-cb2": "^0.5"`. For an editor that should know the classes, point it at
`cb2.stub.php`.

**On Alpine,** or any other system without an engine in the package, build
[the C library](https://github.com/Crdzbird/cb2/blob/main/bindings/c/README.md#against-the-systems-libraries)
and name its folder:

```sh
pie install crdzbird/cb2 --with-cb2-library=/opt/cb2
```

**Windows** is not covered.

Why an extension and not FFI: PHP turns FFI off for web requests unless the
server is set up for it.

## Quick start

```php
<?php

use Cb2\{Cb2Exception, LocalKey, Rules, Token};

$key = LocalKey::generate();
$token = Token::seal($key, [
    'iss' => 'https://issuer.example',
    'aud' => 'api',
    'sub' => 'user-1',
    'exp' => date(DATE_RFC3339, time() + 900),
    'role' => 'admin',
]);

$claims = Token::open($key, $token, new Rules('https://issuer.example', 'api'));
echo "{$claims['sub']} is {$claims['role']}\n";

try {
    Token::open($key, $token, new Rules('https://issuer.example', 'billing'));
} catch (Cb2Exception $refused) {
    echo "refused: {$refused->name}\n";
}
```

It prints `user-1 is admin` and `refused: audience_mismatch`. In a real
service the key comes from a secret store: `$key->toPaserk()` gives its text
form, and `LocalKey::fromPaserk($text)` reads it back.

Times are text in RFC 3339 form, not numbers. An empty array becomes `[]` in
the token; for an empty object give `new stdClass()`. Every array comes back
as an array.

## Signed tokens

Whoever has the public key can check these, and only the secret key makes
them:

```php
<?php

use Cb2\{PublicKey, Rules, SecretKey, Token};

$pair = SecretKey::generate();
$token = Token::sign($pair, [
    'iss' => 'https://issuer.example',
    'aud' => 'api',
    'sub' => 'user-1',
    'exp' => '2099-01-01T00:00:00Z',
]);

$public = PublicKey::fromPaserk($pair->publicKey()->toPaserk());
$claims = Token::verify($public, $token, new Rules('https://issuer.example', 'api'));
echo $claims['sub'], "\n";
```

## What is in it

| class | for |
|---|---|
| `Token` | `seal` and `open` with a shared key, `sign` and `verify` with a key pair, `peekKeyId` |
| `Rules` | what a service expects: issuer and audience, and what else it wants, as named arguments |
| `LocalKey`, `SecretKey`, `PublicKey` | the keys. They cannot be cloned or serialized, and `var_dump` does not show them |
| `Holder`, `Request` | proofs that a client holds the key its token is tied to |
| `KeyWrap`, `KeySeal` | keys encrypted under another key, or to a `RecipientPublicKey` |
| `Compact`, `ClaimTable` | the experimental `cb3` forms, about half as long with a shared key |
| `RawToken` | the formats with any bytes as the message, and no claims |
| `Cb2Exception` | why something was refused; `name` is the same in every language |

The last argument of each call is the implicit assertion: something both
sides know and that is not sent. Leave it out when there is none.

### Use a token once

A replay check gets the id of each token that passed every other rule, and
says whether it sees it for the first time. PHP forgets between requests, so
the ids belong in a store such as Redis:

```php
$rules = new Rules(
    'https://issuer.example',
    'api',
    replay: fn(string $jti): bool => $redis->set("jti:$jti", '1', ['nx', 'ex' => 900]),
);
```

An exception in the check refuses the token and goes on to your code.

### Change keys

Every token names its key. Find the key by that id, then open:

```php
$key = $keys[Token::peekKeyId($token) ?? ''] ?? throw new RuntimeException('unknown key');
$claims = Token::open($key, $token, $rules);
```

## With OAuth and JWT

[cb2-oauth](https://github.com/Crdzbird/cb2/blob/main/oauth/php/README.md)
takes the JWT of a login provider and gives your cb2 token for it, or the
other way around.

## Speed

Apple M3 Max, PHP 8.4.29 in a Debian container with opcache, 2026-12-20, with
other work running on the machine (load average about 12 on 14 cores). Each
package issues the same seven claims, and a check covers the key, the end,
the issuer and the audience. Microseconds per token, median of 101 rounds,
lower is better:

| token | issue | check | characters |
|---|--:|--:|--:|
| cb2.local | 2.8 | 4.5 | 430 |
| cb3.local, compact | 2.3 | 3.5 | 224 |
| cb3.local, claim table | 2.3 | 3.4 | 191 |
| JWT HS256 (firebase/php-jwt 7.3.1) | 3.8 | 5.1 | 285 |
| PASETO v4.local (paragonie/paseto 4.0.3) | 5.0 | 21.0 | 333 |
| cb2.public | 121 | 95 | 4843 |
| JWT EdDSA (firebase/php-jwt 7.3.1) | 15 | 40 | 328 |
| JWT ES256 (firebase/php-jwt 7.3.1) | 48 | 110 | 328 |
| PASETO v4.public (paragonie/paseto 4.0.3) | 17 | 55 | 334 |

- cb2.local is a little faster than JWT HS256 here, although it encrypts:
  the JWT package is written in PHP, this one in C.
- cb2.public is the slowest to issue and by far the largest. It is the only
  one here with a signature made to resist quantum computers.

To run it: `composer install && php bench.php` in `bindings/php/bench` of the
repository.

## Work on the extension

In a clone of the repository the engines come from
`scripts/engine/build_engines.sh`. `scripts/pack.sh` puts them and the source
into the package, and this builds and tests it with the PHP of the machine:

```sh
bash bindings/php/scripts/check.sh
```

After a change to `cb2.stub.php` run `scripts/stub.sh`.

## Licence

MIT. `THIRD_PARTY_NOTICES.txt` has the licences of libsodium, BLAKE3 and
liboqs, which are inside.
