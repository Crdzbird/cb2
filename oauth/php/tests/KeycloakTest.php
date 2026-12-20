<?php

declare(strict_types=1);

namespace Cb2\OAuth\Tests;

use Cb2\OAuth\{Exchange, JwtIssuer, JwtVerifier, OAuthException};

/** Takes real tokens of a Keycloak server; oauth/keycloak/run.sh starts it and sets the two variables. */
final class KeycloakTest extends OAuthTestCase
{
    public function testRealTokens(): void
    {
        [$file, $realm] = [getenv('TOKENS'), getenv('ISSUER')];
        if ($file === false || $realm === false) {
            self::markTestSkipped('no Keycloak server');
        }
        $from = json_decode(file_get_contents($file), true);
        $tokens = self::own();
        $cache = new MemoryCache();
        $exchange = fn(string $type) => new Exchange(new JwtVerifier([new JwtIssuer(
            issuer: $realm,
            audience: 'my-api',
            algorithms: ['RS256'],
            jwksUri: "$realm/protocol/openid-connect/certs",
            type: $type,
        )], $cache), $tokens, ['orders'], ['preferred_username']);
        foreach (['JWT' => 'web', 'at+jwt' => 'rfc9068'] as $type => $client) {
            $made = $exchange($type)->exchange($from[$client]['access_token'], 'orders');
            self::assertSame('ana', $tokens->verify($made->token, 'orders')['preferred_username']);
            self::assertMistake(fn() => $exchange($type)->exchange($from[$client]['id_token'], 'orders'), OAuthException::class);
        }
        $other = $from['no_audience']['access_token'];
        self::assertRefused('invalid_token', 'audience', fn() => $exchange('JWT')->exchange($other, 'orders'));
    }
}
