<?php

/** What the PHP side adds: classes, errors, checks and memory. */

require __DIR__ . '/check.php';

use Cb2\{ClaimTable, Compact, Holder, KeySeal, KeyWrap, LocalKey, PublicKey, RawToken, RecipientKey, Request, Rules, SecretKey, Token};

const ISSUER = 'https://issuer.example';

function claims(string ...$more): array
{
    return ['iss' => ISSUER, 'aud' => 'api', 'sub' => 'user-1', 'jti' => 'id-1', 'exp' => '2099-01-01T00:00:00Z', ...$more];
}

function refused(string $name, Closure $body): void
{
    Check::same($name, Check::verdict($body));
}

/** The message of the error a misuse throws. */
function misuse(string $class, Closure $body): string
{
    try {
        $body();
    } catch (Throwable $error) {
        Check::same($class, get_class($error));
        return $error->getMessage();
    }
    throw new LogicException("no $class");
}

Check::test('claims go in and come out', function () {
    $key = LocalKey::generate();
    $given = claims() + ['roles' => ['admin', 'ops'], 'limits' => ['day' => 5, 'rate' => 1.0], 'name' => "Zo\u{eb}", 'none' => null];
    $opened = Token::open($key, Token::seal($key, $given), new Rules(ISSUER, 'api'));
    Check::same('2099-01-01T00:00:00+00:00', $opened['exp']);
    Check::same($given, array_replace($opened, ['exp' => $given['exp']]));
});
Check::test('signed tokens open with the published key', function () {
    $pair = SecretKey::generate();
    $token = Token::sign($pair, claims(), 'context');
    $public = PublicKey::fromPaserk($pair->publicKey()->toPaserk());
    Check::same('user-1', Token::verify($public, $token, new Rules(ISSUER, 'api'), 'context')['sub']);
    refused('invalid', fn() => Token::verify($public, $token, new Rules(ISSUER, 'api')));
    Check::same($pair->toPaserk(), SecretKey::fromPaserk($pair->toPaserk())->toPaserk());
});
Check::test('every rule refuses by its name', function () {
    $key = LocalKey::generate();
    $token = Token::seal($key, claims());
    $cases = [
        'issuer_mismatch' => new Rules('https://other.example', 'api'),
        'audience_mismatch' => new Rules(ISSUER, 'billing'),
        'subject_mismatch' => new Rules(ISSUER, 'api', subject: 'user-2'),
        'expired' => new Rules(ISSUER, 'api', now: 4_100_000_000),
        'replayed' => new Rules(ISSUER, 'api', seenJti: ['id-1']),
        'too_large' => new Rules(ISSUER, 'api', maxTokenBytes: 100),
        'rules_incomplete' => new Rules(audience: 'api'),
    ];
    foreach ($cases as $name => $rules) {
        refused($name, fn() => Token::open($key, $token, $rules));
    }
    refused('invalid', fn() => Token::open(LocalKey::generate(), $token, new Rules(ISSUER, 'api')));
});
Check::test('the exception has a name, a code and a message', function () {
    try {
        LocalKey::fromBytes('short');
    } catch (Cb2\Cb2Exception $error) {
        Check::same(['argument', 'cb2: argument', true], [$error->name, $error->getMessage(), $error->getCode() !== 0]);
        Check::same(true, $error instanceof RuntimeException);
        return;
    }
    throw new LogicException('nothing was refused');
});
Check::test('a replay check sees each id once', function () {
    $key = LocalKey::generate();
    $seen = [];
    $rules = new Rules(ISSUER, 'api', replay: function (string $jti) use (&$seen): bool {
        $new = !isset($seen[$jti]);
        $seen[$jti] = true;
        return $new;
    });
    $token = Token::seal($key, claims());
    Token::open($key, $token, $rules);
    refused('replayed', fn() => Token::open($key, $token, $rules));
    Check::same(['id-1'], array_keys($seen));
});
Check::test('an exception in a check goes on', function () {
    $key = LocalKey::generate();
    $rules = new Rules(ISSUER, 'api', replay: fn() => throw new DomainException('store is down'));
    Check::same('store is down', misuse(DomainException::class, fn() => Token::open($key, Token::seal($key, claims()), $rules)));
});
Check::test('a check may open a token itself', function () {
    $key = LocalKey::generate();
    $token = Token::seal($key, claims());
    $inner = new Rules(ISSUER, 'api');
    $rules = new Rules(ISSUER, 'api', replay: fn() => Token::open($key, $token, $inner)['sub'] === 'user-1');
    Check::same('user-1', Token::open($key, $token, $rules)['sub']);
});
Check::test('keys are found by their id', function () {
    $key = LocalKey::generate()->withKeyId('key-2026');
    $token = Token::seal($key, claims());
    Check::same('key-2026', Token::peekKeyId($token));
    Check::same(null, Token::peekKeyId('garbage'));
    Check::same(null, $key->withKeyId(null)->keyId());
    Check::same($key->toPaserk(), $key->withKeyId(null)->toPaserk());
    Check::same(LocalKey::generate()->keyId() === null, false);
    refused('argument', fn() => $key->withKeyId("a\u{202e}b"));
    $compact = Compact::seal($key, claims());
    Check::same(Compact::keyDigest('key-2026'), Compact::peekKeyDigest($compact));
});
Check::test('a stolen token is useless without its proof', function () {
    $key = LocalKey::generate();
    $proofKey = LocalKey::generate();
    $token = Token::seal($key, claims(cnf: $proofKey->toPaserk()));
    $request = new Request('GET', 'https://api.example/v1/me', 'nonce-1');
    $proof = Holder::prove($proofKey, $request, $token, 'proof-1');
    $rules = fn(Request $request) => new Rules(ISSUER, 'api', proof: $proof, request: $request, proofReplay: fn() => true);
    refused('missing_proof', fn() => Token::open($key, $token, new Rules(ISSUER, 'api')));
    refused('proof_mismatch', fn() => Token::open($key, $token, $rules(new Request('POST', 'https://api.example/v1/me', 'nonce-1'))));
    Check::same('user-1', Token::open($key, $token, $rules($request))['sub']);
});
Check::test('a client may hold its own key pair', function () {
    $key = LocalKey::generate();
    $pair = SecretKey::generate();
    $token = Token::seal($key, claims(cnf: $pair->publicKey()->toPaserk()));
    $request = new Request('GET', 'https://api.example/v1/me');
    $proof = Holder::prove($pair, $request, $token, 'proof-1');
    $rules = new Rules(ISSUER, 'api', proof: $proof, request: $request, proofReplay: fn() => true);
    Check::same('user-1', Token::open($key, $token, $rules)['sub']);
});
Check::test('compact tokens are shorter, and shorter with a table', function () {
    $key = LocalKey::generate();
    $table = new ClaimTable([ISSUER, 'api']);
    $rules = new Rules(ISSUER, 'api');
    $plain = Compact::seal($key, claims());
    $short = Compact::seal($key, claims(), table: $table);
    Check::same(true, strlen($short) < strlen($plain) && strlen($plain) < strlen(Token::seal($key, claims())));
    Check::same('user-1', Compact::open($key, $short, $rules, table: $table)['sub']);
    refused('invalid', fn() => Compact::open($key, $short, $rules));
    $pair = SecretKey::generate();
    Check::same('user-1', Compact::verify($pair->publicKey(), Compact::sign($pair, claims()), $rules)['sub']);
    refused('argument', fn() => new ClaimTable([]));
    refused('argument', fn() => new ClaimTable([1]));
});
Check::test('keys travel wrapped and sealed', function () {
    [$key, $other, $recipient] = [LocalKey::generate(), LocalKey::generate(), RecipientKey::generate()];
    Check::same($key->toPaserk(), KeyWrap::unwrap(KeyWrap::wrap($other, $key), $other)->toPaserk());
    Check::same($key->toPaserk(), KeySeal::unseal(KeySeal::seal($recipient->publicKey(), $key), $recipient)->toPaserk());
    refused('invalid', fn() => KeyWrap::unwrap(KeyWrap::wrap($other, $key), $key));
});
Check::test('raw tokens carry any bytes', function () {
    $key = LocalKey::generate();
    $pair = SecretKey::generate();
    foreach (['', "\0\xff\0", random_bytes(100_000)] as $message) {
        Check::same($message, RawToken::open($key, RawToken::seal($key, $message, 'f', 'i'), 'f', 'i'));
        Check::same($message, RawToken::verify($pair->publicKey(), RawToken::sign($pair, $message)));
    }
    refused('too_large', fn() => RawToken::open($key, RawToken::seal($key, 'message'), maxTokenBytes: 10));
    misuse(ValueError::class, fn() => RawToken::open($key, '', maxTokenBytes: -1));
});
Check::test('claims JSON cannot hold are refused', function () {
    $key = LocalKey::generate();
    refused('argument', fn() => Token::seal($key, claims() + ['bytes' => "\xff"]));
    refused('argument', fn() => Token::seal($key, claims() + ['number' => NAN]));
    refused('argument', fn() => Token::seal($key, ['a', 'list']));
});
Check::test('keys cannot be copied out by accident', function () {
    $key = LocalKey::generate();
    misuse(Error::class, fn() => clone $key);
    misuse(Exception::class, fn() => serialize($key));
    misuse(Error::class, fn() => new LocalKey());
    Check::same('{}', json_encode($key));
    Check::same(false, $key == LocalKey::generate());
    ob_start();
    var_dump($key);
    Check::same(false, str_contains(ob_get_clean(), $key->toPaserk()));
});
Check::test('rules and tables are made once', function () {
    $rules = new Rules(ISSUER, 'api');
    misuse(Error::class, fn() => $rules->__construct('other', 'api'));
    misuse(Error::class, function () use ($rules) {
        $rules->issuer = 'other';
    });
    $table = new ClaimTable(['a']);
    misuse(Error::class, fn() => $table->__construct(['b']));
    misuse(TypeError::class, fn() => Holder::prove($table, new Request('GET', 'https://api.example/'), 'token', 'id'));
});
Check::test('no memory is left behind', function () {
    $key = LocalKey::generate();
    $round = function () use ($key): void {
        $token = Token::seal($key, claims());
        Token::open($key, $token, new Rules(ISSUER, 'api', replay: fn() => true));
        Check::verdict(fn() => Token::open($key, $token, new Rules(ISSUER, 'billing')));
        Compact::seal($key->withKeyId('another'), claims(), table: new ClaimTable([ISSUER]));
    };
    $round();
    gc_collect_cycles();
    $before = memory_get_usage();
    for ($i = 0; $i < 500; $i++) {
        $round();
    }
    gc_collect_cycles();
    Check::same(true, memory_get_usage() - $before < 4096, 'grew by ' . (memory_get_usage() - $before));
});
Check::test('the version is the one of the library', function () {
    $file = __DIR__ . '/../../../VERSION';
    Check::same(trim(file_get_contents($file)), phpversion('cb2'));
});

Check::end();
