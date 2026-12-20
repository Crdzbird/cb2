<?php

declare(strict_types=1);

namespace Cb2\OAuth\Tests;

use Cb2\LocalKey;
use Cb2\OAuth\{AccessTokens, JwtIssuer, Keys, OAuthException, Signing};
use Firebase\JWT\JWT;
use PHPUnit\Framework\TestCase;

abstract class OAuthTestCase extends TestCase
{
    protected const LOGIN = 'https://login.example';
    protected const ME = 'https://me.example';
    protected const PARTNER = 'https://partner.example';

    private static ?\OpenSSLAsymmetricKey $private = null;

    protected static function private(): \OpenSSLAsymmetricKey
    {
        return self::$private ??= openssl_pkey_new(['private_key_bits' => 2048]);
    }

    /** @return array<string, mixed> */
    protected static function keySet(): array
    {
        $key = openssl_pkey_get_details(self::private())['rsa'];
        $text = JWT::urlsafeB64Encode(...);
        return ['keys' => [['kty' => 'RSA', 'kid' => '1', 'alg' => 'RS256', 'n' => $text($key['n']), 'e' => $text($key['e'])]]];
    }

    /** @param array<string, mixed> $change */
    protected static function jwt(string $kid = '1', array $change = []): string
    {
        $claims = $change + [
            'iss' => self::LOGIN, 'aud' => 'me', 'sub' => 'user-1', 'client_id' => 'web', 'scope' => 'read write', 'exp' => time() + 600,
        ];
        return JWT::encode($claims, self::private(), 'RS256', $kid, ['typ' => 'at+jwt']);
    }

    protected static function issuer(mixed ...$change): JwtIssuer
    {
        return new JwtIssuer(...$change + [
            'issuer' => self::LOGIN, 'audience' => 'me', 'algorithms' => ['RS256'], 'jwks' => self::keySet(),
        ]);
    }

    protected static function own(): AccessTokens
    {
        return new AccessTokens(self::ME, Keys::shared(LocalKey::generate()));
    }

    protected static function signing(): Signing
    {
        return new Signing(self::ME, self::private(), '1', 'RS256');
    }

    protected static function assertRefused(string $error, string $reason, \Closure $call): void
    {
        try {
            $call();
        } catch (OAuthException $refusal) {
            self::assertSame([$error, $reason], [$refusal->error, $refusal->reason]);
            return;
        }
        self::fail("not refused as $error: $reason");
    }

    /** @param class-string<\Throwable> $class */
    protected static function assertMistake(\Closure $call, string $class = \InvalidArgumentException::class): void
    {
        try {
            $call();
        } catch (\Throwable $error) {
            self::assertInstanceOf($class, $error);
            return;
        }
        self::fail('accepted');
    }
}
