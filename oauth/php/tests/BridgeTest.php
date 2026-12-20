<?php

declare(strict_types=1);

namespace Cb2\OAuth\Tests;

use Cb2\{LocalKey, SecretKey};
use Cb2\OAuth\{Bridge, Draft, JwtVerifier, Providers, SigningKey};
use Firebase\JWT\{JWK, JWT};

final class BridgeTest extends OAuthTestCase
{
    private const TYPE = 'urn:ietf:params:oauth:token-type:';

    private static function bridge(mixed ...$change): Bridge
    {
        $pair = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
        openssl_pkey_export($pair, $pem);
        return new Bridge(...$change + [
            'issuer' => self::ME,
            'services' => ['orders', 'billing'],
            'key' => LocalKey::generate()->toPaserk(),
            'trust' => [self::issuer(name: 'login')],
            'partners' => [self::PARTNER],
            'signing' => new SigningKey($pem, 'me-1', 'ES256'),
        ]);
    }

    /** @return array<string, mixed> */
    private static function read(Bridge $own, string $jwt): array
    {
        $claims = (array) JWT::decode($jwt, JWK::parseKeySet($own->jwks()));
        self::assertSame([self::ME, self::PARTNER], [$claims['iss'], $claims['aud']]);
        return $claims;
    }

    private static function left(array $claims): int
    {
        return strtotime($claims['exp']) - time();
    }

    public function testThereAndBack(): void
    {
        $own = self::bridge();
        $token = $own->fromJwt('Bearer ' . self::jwt(), 'orders', scope: 'read');
        $claims = $own->open("bearer $token", 'orders', scope: 'read');
        self::assertSame(['login|user-1', 'read', 'web'], [$claims['sub'], $claims['scope'], $claims['client_id']]);
        $out = self::read($own, $own->toJwt($token, self::PARTNER));
        self::assertSame(['login|user-1', 'read'], [$out['sub'], $out['scope']]);
        self::assertArrayNotHasKey('d', $own->jwks()['keys'][0]);
    }

    public function testAFunctionChangesATokenInEitherDirection(): void
    {
        $seen = [];
        $own = self::bridge(change: function (Draft $draft, array $old) use (&$seen): void {
            $seen[] = [$draft->isJwt, $old['sub']];
            $draft->claims['tenant'] = 'acme';
        });
        $token = $own->fromJwt(self::jwt(), 'orders', change: function (Draft $draft): void {
            [$draft->subject, $draft->scope, $draft->lifetime] = ['ana', ['read', 'print'], 60];
            $draft->claims['role'] = 'admin';
        });
        $claims = $own->open($token, 'orders', scope: 'read print');
        self::assertSame(['ana', 'acme', 'admin'], [$claims['sub'], $claims['tenant'], $claims['role']]);
        self::assertLessThanOrEqual(60, self::left($claims));
        $jwt = $own->toJwt($token, self::PARTNER, change: fn(Draft $draft, array $old) => $draft->claims['role'] = $old['role']);
        $out = self::read($own, $jwt);
        self::assertSame(['acme', 'admin'], [$out['tenant'], $out['role']]);
        self::assertSame([[false, 'user-1'], [true, 'ana']], $seen);
    }

    public function testACb2TokenBecomesAnotherAndNeverLivesLonger(): void
    {
        $own = self::bridge();
        $token = $own->issue('ben', 'orders', 'read write', lifetime: 100, claims: ['role' => 'ops']);
        $other = $own->change($token, 'billing', function (Draft $draft): void {
            $draft->lifetime = 9_999;
            $draft->claims['reason'] = 'refund';
        }, scope: 'read');
        $claims = $own->open($other, 'billing');
        self::assertSame(['ben', 'read', 'ops', 'refund'], [$claims['sub'], $claims['scope'], $claims['role'], $claims['reason']]);
        self::assertLessThanOrEqual(100, self::left($claims));
        $tied = $own->issue('ben', 'orders', cnf: LocalKey::generate()->toPaserk());
        self::assertRefused('invalid_token', 'missing_proof', fn() => $own->change($tied, 'orders'));
    }

    public function testWhatAChangeCannotDo(): void
    {
        $own = self::bridge();
        $token = $own->fromJwt(self::jwt(), 'orders', change: fn(Draft $draft) => $draft->lifetime = 999_999);
        self::assertLessThanOrEqual(600, self::left($own->open($token, 'orders')));
        foreach (['iss', 'aud', 'exp', 'sub', 'cnf'] as $name) {
            $puts = fn(Draft $draft) => $draft->claims[$name] = 'x';
            self::assertMistake(fn() => $own->fromJwt(self::jwt(), 'orders', change: $puts));
            self::assertMistake(fn() => $own->toJwt($token, self::PARTNER, change: $puts));
        }
        self::assertMistake(fn() => $own->toJwt($token, self::PARTNER, change: fn(Draft $draft) => $draft->subject = ''));
        self::assertMistake(fn() => $own->toJwt($token, self::PARTNER, change: fn(Draft $draft) => $draft->audience = 'x'), \Error::class);
        $blocked = fn() => throw new \DomainException('blocked');
        self::assertMistake(fn() => $own->fromJwt(self::jwt(), 'orders', change: $blocked), \DomainException::class);
    }

    public function testRefusalsHaveAStatusToAnswerWith(): void
    {
        $own = self::bridge();
        $token = $own->issue('ben', 'orders', 'read');
        foreach ([
            [401, fn() => $own->open($token, 'billing')],
            [403, fn() => $own->open($token, 'orders', 'write')],
            [401, fn() => $own->open(null, 'orders')],
            [400, fn() => $own->toJwt($token, 'https://stranger.example')],
            [400, fn() => $own->issue('ben', 'payroll')],
        ] as [$status, $call]) {
            try {
                $call();
                self::fail('accepted');
            } catch (\Cb2\OAuth\OAuthException $refusal) {
                self::assertSame($status, $refusal->status());
            }
        }
    }

    public function testTheTokenEndpointGoesBothWays(): void
    {
        $own = self::bridge(change: fn(Draft $draft) => $draft->claims['via'] = 'endpoint');
        $form = [
            'grant_type' => 'urn:ietf:params:oauth:grant-type:token-exchange',
            'subject_token_type' => self::TYPE . 'access_token',
        ];
        $made = $own->answer(http_build_query(['subject_token' => self::jwt(), 'audience' => 'orders'] + $form))->body['access_token'];
        self::assertSame('endpoint', $own->open($made, 'orders')['via']);
        $back = ['subject_token' => $made, 'audience' => self::PARTNER, 'requested_token_type' => self::TYPE . 'jwt'];
        self::assertSame(200, $own->answer(http_build_query($back + $form))->status);
        self::assertSame('login|user-1', $own->introspect($made, 'orders')['sub']);
        self::assertSame(['active' => false], $own->introspect($made, 'billing'));
    }

    public function testKeysChangeAndPairsPublishTheirHalves(): void
    {
        [$old, $recent] = [SecretKey::generate()->toPaserk(), SecretKey::generate()->toPaserk()];
        $token = self::bridge(key: $old)->issue('ben', 'orders');
        $own = self::bridge(key: [$recent, $old]);
        self::assertSame('ben', $own->open($token, 'orders')['sub']);
        self::assertCount(2, $own->publicKeys()['keys']);
        foreach ([['key' => 'secret'], ['key' => []], ['key' => [LocalKey::generate()->toPaserk(), $old]], ['partners' => []], ['services' => []]] as $wrong) {
            self::assertMistake(fn() => self::bridge(...$wrong));
        }
        self::assertMistake(fn() => self::bridge(key: [], keysAt: 'https://me.example/keys'));
        self::assertMistake(fn() => self::bridge(trust: [])->fromJwt('x', 'orders'), \LogicException::class);
    }

    public function testEveryKindOfSigningKeyPublishesItsHalf(): void
    {
        $sodium = sodium_crypto_sign_secretkey(sodium_crypto_sign_keypair());
        $keys = [
            new SigningKey(self::private(), '1', 'RS256'),
            new SigningKey(openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'secp384r1']), '2', 'ES384'),
            new SigningKey(base64_encode($sodium), '3', 'EdDSA'),
        ];
        foreach ($keys as $key) {
            $own = self::bridge(signing: $key);
            self::assertSame('ben', self::read($own, $own->toJwt($own->issue('ben', 'orders'), self::PARTNER))['sub']);
        }
    }

    public function testTheProvidersHaveTheSettingsOfTheDocument(): void
    {
        $tenant = '3b2c1d4e-0000-4000-8000-000000000000';
        $all = [
            Providers::google('client', scopes: ['read']),
            Providers::auth0('https://me.eu.auth0.com/', 'api'),
            Providers::entra($tenant, 'api'),
            Providers::keycloak('https://login.example/realms/main/', 'api'),
        ];
        self::assertSame([
            'https://accounts.google.com',
            'https://me.eu.auth0.com/',
            "https://login.microsoftonline.com/$tenant/v2.0",
            'https://login.example/realms/main',
        ], array_map(fn($one) => $one->issuer, $all));
        new JwtVerifier($all, new MemoryCache());
        $second = fn(mixed ...$options) => Providers::keycloak('https://b.example/realms/x', 'api', ...$options);
        self::assertMistake(fn() => new JwtVerifier([$all[3], $second()], new MemoryCache()));
        new JwtVerifier([$all[3], $second(name: 'staff', type: 'at+jwt')], new MemoryCache());
    }
}
