<?php

declare(strict_types=1);

namespace Cb2\OAuth\Tests;

use Cb2\{LocalKey, PublicKey};
use Cb2\OAuth\{AccessTokens, Exchange, Introspection, JwtIssuer, JwtVerifier, Keys, Kind, OAuthException, Service};
use PHPUnit\Framework\Attributes\DataProvider;

/** The cases every implementation of docs/OAUTH.md answers the same way. */
final class CasesTest extends OAuthTestCase
{
    /** @return array<string, mixed> */
    private static function cases(): array
    {
        static $cases = null;
        return $cases ??= json_decode(file_get_contents(__DIR__ . '/../../vectors/cases.json'), true, flags: JSON_THROW_ON_ERROR);
    }

    /** @return iterable<string, array{array<string, mixed>}> */
    private static function named(array $cases): iterable
    {
        foreach ($cases as $case) {
            yield $case['name'] => [$case];
        }
    }

    public static function jwts(): iterable
    {
        return self::named(self::cases()['jwts']);
    }

    public static function exchanges(): iterable
    {
        return self::named(self::cases()['exchange']);
    }

    public static function accessTokens(): iterable
    {
        return self::named(self::cases()['access_tokens']['tokens']);
    }

    private static function verifier(): JwtVerifier
    {
        $issuer = function (array $given): JwtIssuer {
            $idTokens = ($given['accepts'] ?? null) === 'id_token';
            return new JwtIssuer(
                issuer: $given['issuer'],
                audience: $given['audience'],
                algorithms: $given['algorithms'],
                jwks: $given['jwks'],
                accepts: $idTokens ? Kind::IdToken : Kind::AccessToken,
                type: $given['type'] ?? null,
                subject: fn(array $claims): string => $given['subject_prefix'] . $claims['sub'],
                clients: $given['clients'] ?? [],
                scopes: $given['scopes'] ?? [],
            );
        };
        return new JwtVerifier(array_map($issuer, self::cases()['issuers']), clock: self::clock());
    }

    private static function clock(): \Closure
    {
        return fn(): int => self::cases()['now'];
    }

    private static function tokens(Keys $keys): AccessTokens
    {
        return new AccessTokens(self::ME, $keys, clock: self::clock());
    }

    private static function local(): AccessTokens
    {
        return self::tokens(Keys::shared(LocalKey::fromPaserk(self::cases()['access_tokens']['local_key'])));
    }

    #[DataProvider('jwts')]
    public function testJwt(array $case): void
    {
        $kind = isset($case['checks']['kind']) ? Kind::from($case['checks']['kind']) : null;
        $verify = fn() => self::verifier()->verify($case['token'], nonce: $case['checks']['nonce'] ?? null, kind: $kind);
        if (isset($case['refused'])) {
            self::assertRefused('invalid_token', $case['refused'], $verify);
            return;
        }
        $found = $verify();
        self::assertSame($case['accepted'], ['subject' => $found->subject, 'client_id' => $found->clientId, 'scope' => $found->scope]);
    }

    #[DataProvider('exchanges')]
    public function testExchange(array $case): void
    {
        $tokens = self::local();
        $services = array_map(fn(array $given) => new Service($given['scopes'] ?? null, $given['lifetime'] ?? null), self::cases()['services']);
        $exchange = new Exchange(self::verifier(), $tokens, $services, ['email']);
        $jwt = array_column(self::cases()['jwts'], 'token', 'name')[$case['jwt']];
        try {
            $made = $exchange->exchange($jwt, $case['audience'], $case['asked'] ?? null);
        } catch (OAuthException $refusal) {
            self::assertSame($case['error'] ?? 'nothing', $refusal->error);
            return;
        }
        self::assertSame([$case['scope'], $case['expires_in'], null], [$made->scope, $made->expiresIn, $case['error'] ?? null]);
        $claims = $tokens->verify($made->token, $case['audience']);
        self::assertSame('user@example.com', $claims['email']);
        self::assertIsString($claims['origin']['iss']);
        self::assertSame(self::cases()['now'] + $case['expires_in'], strtotime($claims['exp']));
    }

    #[DataProvider('accessTokens')]
    public function testAccessToken(array $case): void
    {
        $public = PublicKey::fromPaserk(self::cases()['access_tokens']['public_key']);
        $tokens = str_starts_with($case['token'], 'cb2.public.') ? self::tokens(Keys::checking($public)) : self::local();
        $answer = (new Introspection($tokens))->answer($case['token'], 'orders');
        $verify = fn(): array => $tokens->verify($case['token'], 'orders', 'read');
        if (isset($case['refused'])) {
            self::assertRefused('invalid_token', $case['refused'], $verify);
            self::assertSame(['active' => false], $answer);
            return;
        }
        $names = array_flip(['sub', 'client_id', 'scope', 'exp']);
        self::assertEquals(array_intersect_key($case['claims'], $names), array_intersect_key($verify(), $names));
        self::assertSame(self::cases()['now'] + 900, $answer['exp']);
    }
}
