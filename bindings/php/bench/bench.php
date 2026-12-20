<?php

/**
 * cb2 against the JWT and PASETO packages PHP programs use most, on the same
 * claims. Every check is a whole one: key, end, issuer and audience.
 *
 * usage: php bench.php [--smoke]
 */

declare(strict_types=1);

require __DIR__ . '/vendor/autoload.php';

use Cb2\{ClaimTable, Compact, LocalKey, Rules, SecretKey, Token};
use Firebase\JWT\{JWT, Key};
use ParagonIE\Paseto\{Builder, Parser, Purpose, ProtocolCollection};
use ParagonIE\Paseto\Keys\{AsymmetricSecretKey, SymmetricKey};
use ParagonIE\Paseto\Protocol\Version4;
use ParagonIE\Paseto\Rules\{ForAudience, IssuedBy, NotExpired};

const ISSUER = 'https://issuer.example';
const ID = '4f1c2a9e-7b1d-4c55-9d0e-2a6b8c3f1e77';

$smoke = in_array('--smoke', $argv, true);

/** The median microseconds of one call. */
function micros(Closure $call): float
{
    global $smoke;
    $round = $smoke ? 10_000 : 5_000_000;
    $run = function (int $calls) use ($call): int {
        $start = hrtime(true);
        for ($i = 0; $i < $calls; $i++) {
            $call();
        }
        return hrtime(true) - $start;
    };
    for ($calls = 1; $run($calls) < $round; $calls *= 2);
    $times = array_map(fn(): float => $run($calls) / $calls / 1000, range(1, $smoke ? 1 : 101));
    sort($times);
    return $times[intdiv(count($times), 2)];
}

function row(string $name, Closure $issue, Closure $check): void
{
    $token = $issue();
    if ($check($token)['sub'] !== 'user-1') {
        throw new LogicException($name);
    }
    printf("| %s | %.1f | %.1f | %d |\n", $name, micros($issue), micros(fn() => $check($token)), strlen($token));
}

$now = time();
$claims = ['iss' => ISSUER, 'sub' => 'user-1', 'aud' => 'api'];
$mine = $claims + ['exp' => '2099-01-01T00:00:00Z', 'iat' => '2026-01-01T00:00:00Z', 'jti' => ID, 'role' => 'admin'];
$theirs = $claims + ['exp' => $now + 86400, 'iat' => $now, 'jti' => ID, 'role' => 'admin'];
$rules = new Rules(ISSUER, 'api');
[$key, $pair] = [LocalKey::generate(), SecretKey::generate()];
[$public, $table] = [$pair->publicKey(), new ClaimTable([ISSUER, 'api'])];

echo "| token | issue (us) | check (us) | characters |\n|---|--:|--:|--:|\n";
row('cb2.local', fn() => Token::seal($key, $mine), fn($token) => Token::open($key, $token, $rules));
row('cb3.local, compact', fn() => Compact::seal($key, $mine), fn($token) => Compact::open($key, $token, $rules));
row(
    'cb3.local, claim table',
    fn() => Compact::seal($key, $mine, '', $table),
    fn($token) => Compact::open($key, $token, $rules, '', $table),
);
row('cb2.public', fn() => Token::sign($pair, $mine), fn($token) => Token::verify($public, $token, $rules));

/** firebase/php-jwt checks the times; the issuer and the audience are left to the program. */
$jwt = function (string $algorithm, mixed $private, mixed $public) use ($theirs): void {
    $key = new Key($public, $algorithm);
    row("JWT $algorithm", fn() => JWT::encode($theirs, $private, $algorithm), function (string $token) use ($key): array {
        $claims = (array) JWT::decode($token, $key);
        if ($claims['iss'] !== ISSUER || $claims['aud'] !== 'api') {
            throw new UnexpectedValueException('issuer or audience');
        }
        return $claims;
    });
};
$secret = random_bytes(32);
$jwt('HS256', $secret, $secret);
$ed = sodium_crypto_sign_keypair();
$jwt('EdDSA', base64_encode(sodium_crypto_sign_secretkey($ed)), base64_encode(sodium_crypto_sign_publickey($ed)));
$ec = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
$jwt('ES256', $ec, openssl_pkey_get_details($ec)['key']);

$paseto = function (string $name, Purpose $purpose, $making, $checking) use ($mine): void {
    $parser = new Parser(ProtocolCollection::v4(), $purpose, $checking);
    $parser->addRule(new NotExpired())->addRule(new IssuedBy(ISSUER))->addRule(new ForAudience('api'));
    $make = fn() => (new Builder())->setVersion(new Version4())->setPurpose($purpose)->setKey($making)->setClaims($mine)->toString();
    row($name, $make, fn(string $token) => $parser->parse($token)->getClaims());
};
$shared = SymmetricKey::generate(new Version4());
$paseto('PASETO v4.local', Purpose::local(), $shared, $shared);
$own = AsymmetricSecretKey::generate(new Version4());
$paseto('PASETO v4.public', Purpose::public(), $own, $own->getPublicKey());
