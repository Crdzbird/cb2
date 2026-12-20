<?php

/**
 * The committed vectors, which the C++ library made and every implementation
 * must agree with.
 */

require __DIR__ . '/check.php';

use Cb2\{ClaimTable, Compact, Holder, KeySeal, KeyWrap, LocalKey, PublicKey, RawToken, RecipientKey, Request, Rules, SecretKey, Token};

function load(string $name): array
{
    $text = file_get_contents(__DIR__ . "/../../../tests/vectors/$name.json");
    return json_decode($text, true, flags: JSON_THROW_ON_ERROR);
}

/** The rules of a vector, with changes by name. */
function rules(array $given, array $more = []): Rules
{
    return new Rules(...[
        'issuer' => $given['issuer'] ?? null,
        'audience' => $given['audience'] ?? null,
        'subject' => $given['subject'] ?? null,
        'allowAnyIssuer' => !isset($given['issuer']) && !($given['require-issuer'] ?? true),
        'allowAnyAudience' => !isset($given['audience']) && !($given['require-audience'] ?? true),
        'requireExp' => $given['require-exp'] ?? true,
        'now' => $given['now'],
        'clockSkew' => $given['clock-skew'] ?? 0,
        'maxLifetime' => $given['max-lifetime'] ?? null,
        'maxTokenBytes' => $given['max-token-bytes'] ?? null,
        'seenJti' => $given['seen-jti'] ?? null,
        'requireCnf' => $given['require-cnf'] ?? false,
        'ignoreCnf' => $given['ignore-cnf'] ?? false,
        ...$more,
    ]);
}

function named(LocalKey|PublicKey $key, ?string $id): LocalKey|PublicKey
{
    return $id === null || $id === '' ? $key : $key->withKeyId($id);
}

foreach (load('claims')['tests'] as $test) {
    Check::test("claims, {$test['name']}", function () use ($test) {
        $local = $test['purpose'] === 'local';
        $key = $local ? LocalKey::fromBytes(hex2bin($test['key'])) : PublicKey::fromBytes(hex2bin($test['public-key']));
        $key = named($key, $test['verifier-key-id'] ?? ($local ? $test['key-id'] ?? null : null));
        $open = $local ? Token::open(...) : Token::verify(...);
        $verdict = Check::verdict(
            fn() => $open($key, $test['token'], rules($test['rules']), $test['implicit-assertion'] ?? ''),
            $claims,
        );
        Check::same($test['expect'], $verdict);
        if ($verdict === 'ok') {
            Check::same(json_decode($test['payload'], true), $claims);
        }
    });
}

$proofs = load('proofs');
foreach ($proofs['tests'] as $test) {
    Check::test("proof, {$test['name']}", function () use ($proofs, $test) {
        $access = $proofs['access-tokens'][$test['access-token']];
        $request = $test['request'] ?? null;
        $more = ($test['proof'] ?? '') === '' ? [] : [
            'proof' => $test['proof'],
            'request' => new Request($request['htm'], $request['htu'], $request['nonce'] ?? null),
        ];
        $given = ['issuer' => $proofs['issuer'], 'audience' => $proofs['audience'], 'seen-jti' => null] + $test['rules'];
        $rules = rules($given, $more + [
            'proofLifetime' => $test['rules']['proof-lifetime'],
            'proofSeenJti' => $test['rules']['seen-jti'] ?? [],
        ]);
        Check::same($test['expect'], Check::verdict(fn() => $access['purpose'] === 'local'
            ? Token::open(LocalKey::fromBytes(hex2bin($access['key'])), $access['token'], $rules)
            : Token::verify(PublicKey::fromBytes(hex2bin($access['issuer-public-key'])), $access['token'], $rules)));
    });
}
foreach ($proofs['normalisation'] as $test) {
    Check::test("target, {$test['input']}", function () use ($test) {
        $verdict = Check::verdict(fn() => Holder::normalizeTarget($test['input']), $target);
        Check::same($test['output'] === null ? 'argument' : 'ok', $verdict);
        Check::same($test['output'], $target);
    });
}

$compact = load('cb3');
foreach ([...$compact['opens'], ...$compact['table']['opens']] as $test) {
    Check::test("compact, {$test['name']}", function () use ($compact, $test) {
        $key = named(LocalKey::fromBytes(hex2bin($compact['open-key'])), $test['verifier-key-id'] ?? null);
        $table = isset($test['table']) ? new ClaimTable($test['table']) : null;
        Check::same($test['expect'], Check::verdict(
            fn() => Compact::open($key, $test['token'], rules($test['rules']), $test['implicit-assertion'] ?? '', $table),
        ));
    });
}
foreach ($compact['public'] as $at => $test) {
    Check::test("compact signed, $at", function () use ($test) {
        $key = PublicKey::fromBytes(hex2bin($test['public-key']));
        $rules = new Rules(allowAnyIssuer: true, allowAnyAudience: true, requireExp: false, now: 1_700_000_000, ignoreCnf: true);
        $claims = Compact::verify($key, $test['token'], $rules, $test['implicit-assertion'] ?? '');
        Check::same(json_decode($test['claims'], true), $claims);
    });
}
/** PHP reads -0 as 0, which a compact token can carry, so that case cannot be asked here. */
$askable = array_filter($compact['refused'], fn(array $test) => !str_contains($test['claims'], ':-0}'));
foreach ($askable as $at => $test) {
    Check::test("compact refused, $at", function () use ($test) {
        $claims = json_decode($test['claims'], true);
        Check::same('argument', Check::verdict(fn() => Compact::seal(LocalKey::generate(), $claims)));
    });
}
foreach ($compact['table']['digests'] as $at => $test) {
    Check::test("claim table, $at", function () use ($test) {
        Check::same($test['digest'], bin2hex((new ClaimTable($test['entries']))->digest()));
    });
}

foreach (['cb2_local' => 'key', 'cb2_public' => 'public-key'] as $file => $kind) {
    foreach (load($file)['tests'] as $test) {
        Check::test("raw, {$test['name']}", function () use ($kind, $test) {
            $key = hex2bin($test[$kind]);
            $bound = [$test['footer'] ?? '', $test['implicit-assertion'] ?? ''];
            $verdict = Check::verdict(fn() => $kind === 'key'
                ? RawToken::open(LocalKey::fromBytes($key), $test['token'], ...$bound)
                : RawToken::verify(PublicKey::fromBytes($key), $test['token'], ...$bound), $message);
            Check::same($test['expect-fail'] ?? false, $verdict !== 'ok');
            if ($verdict === 'ok') {
                Check::same($test['payload'], $message);
            }
        });
    }
}
$tamper = load('cb2_local')['tamper'];
$open = fn(array $test): string => Check::verdict(fn() => RawToken::open(
    LocalKey::fromBytes(hex2bin($tamper['key'])), $test['token'], $tamper['footer'], $tamper['implicit-assertion'],
));
Check::test('raw, as it was', fn() => Check::same('ok', $open($tamper)));
foreach ($tamper['cases'] as $test) {
    Check::test("raw, changed at {$test['position']}", fn() => Check::same('invalid', $open($test)));
}

Check::test('key texts', function () {
    $vectors = load('paserk');
    $local = LocalKey::fromBytes(hex2bin($vectors['local']['key']));
    Check::same($vectors['local']['kcb2.local'], $local->toPaserk());
    Check::same($vectors['local']['kcb2.lid'], $local->paserkId());
    $wrapping = LocalKey::fromBytes(hex2bin($vectors['local-wrap']['wrapping-key']));
    Check::same($local->toPaserk(), KeyWrap::unwrap($vectors['local-wrap']['kcb2.local-wrap'], $wrapping)->toPaserk());
    $public = PublicKey::fromBytes(hex2bin($vectors['public']['public-key']));
    Check::same($vectors['public']['kcb2.public'], $public->toPaserk());
    Check::same($vectors['public']['kcb2.pid'], $public->paserkId());
});
Check::test('sealed keys', function () {
    $vectors = load('seal');
    $recipient = RecipientKey::fromBytes(hex2bin($vectors['recipient']['secret']));
    Check::same($vectors['recipient']['kcb2.recipient-secret'], $recipient->toPaserk());
    Check::same($vectors['recipient']['kcb2.recipient'], $recipient->publicKey()->toPaserk());
    Check::same($vectors['recipient']['kcb2.rid'], $recipient->paserkId());
    Check::same($vectors['recipient']['kcb2.rid'], $recipient->publicKey()->paserkId());
    $key = LocalKey::fromBytes(hex2bin($vectors['sealed']['key']));
    Check::same($key->toPaserk(), KeySeal::unseal($vectors['sealed']['kcb2.seal'], $recipient)->toPaserk());
    foreach ($vectors['failures'] as $test) {
        $other = RecipientKey::fromBytes(hex2bin($test['recipient-secret']));
        Check::same(false, Check::verdict(fn() => KeySeal::unseal($test['kcb2.seal'], $other)) === 'ok', $test['name']);
    }
});
Check::test('weak keys', function () {
    foreach (load('cb2_local')['weak-keys'] as $test) {
        Check::same('argument', Check::verdict(fn() => LocalKey::fromBytes(hex2bin($test['key']))));
    }
    foreach (load('cb2_public')['rejected-secret-keys'] as $test) {
        Check::same('argument', Check::verdict(fn() => SecretKey::fromBytes(hex2bin($test['secret-key']))));
    }
});

Check::end();
