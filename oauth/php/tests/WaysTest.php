<?php

declare(strict_types=1);

namespace Cb2\OAuth\Tests;

use Cb2\{Holder, LocalKey, Request, Rules, SecretKey};
use Cb2\OAuth\{AccessTokens, Exchange, HandOut, JwtVerifier, Keys, Kind, Service, Signing, TokenEndpoint};
use Firebase\JWT\{JWK, JWT};

final class WaysTest extends OAuthTestCase
{
    private const FORM = 'urn:ietf:params:oauth:token-type:';

    private static function exchange(?AccessTokens $tokens = null): Exchange
    {
        return new Exchange(new JwtVerifier([self::issuer()]), $tokens ?? self::own(), ['orders']);
    }

    public function testMadeUpKeyNamesDoNotFetchTheListAgain(): void
    {
        $server = new Server(self::keySet());
        $cache = new MemoryCache();
        $verifier = fn() => new JwtVerifier([self::issuer(jwks: null, jwksUri: $server->address)], $cache);
        $verifier()->verify(self::jwt());
        for ($i = 0; $i < 5; $i++) {
            self::assertRefused('invalid_token', 'signature', fn() => $verifier()->verify(self::jwt("made-up-$i")));
        }
        self::assertSame(1, $server->hits());
    }

    public function testAProviderThatIsDownIsNoFaultOfTheToken(): void
    {
        $server = new Server(self::keySet());
        $verify = fn() => (new JwtVerifier([self::issuer(jwks: null, jwksUri: $server->address)], new MemoryCache()))->verify(self::jwt());
        foreach ([500, 302, 404] as $status) {
            $server->say(self::keySet(), $status);
            self::assertRefused('temporarily_unavailable', 'keys', $verify);
        }
        foreach ([[], ['keys' => 'none'], ['keys' => [], 'more' => str_repeat('x', 1_000_000)]] as $body) {
            $server->say($body);
            self::assertRefused('temporarily_unavailable', 'keys', $verify);
        }
        unset($server);
        self::assertRefused('temporarily_unavailable', 'keys', fn() => (new JwtVerifier(
            [self::issuer(jwks: null, jwksUri: 'http://127.0.0.1:1/')],
            new MemoryCache(),
        ))->verify(self::jwt()));
    }

    public function testWhatIsUnsafeIsRefusedAtTheStart(): void
    {
        self::assertMistake(fn() => self::issuer(algorithms: ['HS256']));
        self::assertMistake(fn() => self::issuer(algorithms: ['none']));
        self::assertMistake(fn() => self::issuer(algorithms: []));
        self::assertMistake(fn() => self::issuer(audience: ''));
        self::assertMistake(fn() => self::issuer(jwks: null));
        self::assertMistake(fn() => self::issuer(jwks: ['no' => 'keys']));
        self::assertMistake(fn() => self::issuer(scopes: ['read']));
        self::assertMistake(fn() => new JwtVerifier([]));
        self::assertMistake(fn() => new JwtVerifier([self::issuer(), self::issuer(issuer: 'https://other.example')]));
        self::assertMistake(fn() => new JwtVerifier([self::issuer(jwks: null, jwksUri: 'https://login.example/jwks')]));
        foreach (['http://login.example/jwks', 'file:///etc/passwd', 'http://localhost.example/', 'php://input', 'nothing'] as $address) {
            self::assertMistake(fn() => new JwtVerifier([self::issuer(jwks: null, jwksUri: $address)], new MemoryCache()));
        }
        self::assertMistake(fn() => new Signing(self::ME, 'secret', '1', 'HS256'));
        self::assertMistake(fn() => new Exchange(new JwtVerifier([self::issuer()]), self::own(), []));
    }

    public function testATokenTiedToAClientNeedsTheWordOfTheCaller(): void
    {
        $tied = self::jwt(change: ['cnf' => ['jkt' => 'x']]);
        self::assertRefused('invalid_token', 'sender_constrained', fn() => self::exchange()->exchange($tied, 'orders'));
        self::assertSame('read write', self::exchange()->exchange($tied, 'orders', proofChecked: true)->scope);
    }

    public function testServicesFollowAChangeOfKeys(): void
    {
        [$first, $second] = [SecretKey::generate(), SecretKey::generate()];
        $server = new Server(Keys::list($first));
        $now = time();
        $cache = new MemoryCache();
        $clock = function () use (&$now): int {
            return $now;
        };
        $service = fn() => new AccessTokens(self::ME, Keys::at($server->address, $cache, $clock));
        $issue = fn(SecretKey ...$keys) => (new AccessTokens(self::ME, Keys::signing(...$keys)))->issue('u', 'web', 'orders')->token;
        [$old, $recent] = [$issue($first), $issue($second, $first)];
        self::assertSame('u', $service()->verify($old, 'orders')['sub']);
        self::assertRefused('invalid_token', 'invalid', fn() => $service()->verify($recent, 'orders'));
        self::assertSame(1, $server->hits());
        $server->say(Keys::list($second, $first));
        $now += 31;
        self::assertSame('u', $service()->verify($recent, 'orders')['sub']);
        self::assertSame('u', $service()->verify($old, 'orders')['sub']);
        self::assertSame(2, $server->hits());
        self::assertMistake(fn() => $service()->issue('u', 'web', 'orders'), \LogicException::class);
    }

    public function testHandOut(): void
    {
        $tokens = self::own();
        $way = new HandOut($tokens, ['orders'], self::signing(), [self::PARTNER => new Service(['read'])]);
        $token = $tokens->issue('u', 'web', 'orders', 'read write', lifetime: 100)->token;
        $made = $way->exchange($token, self::PARTNER);
        $header = new \stdClass();
        $claims = JWT::decode($made->token, JWK::parseKeySet(self::keySet()), $header);
        self::assertSame(['at+jwt', '1'], [$header->typ, $header->kid]);
        self::assertSame(['u', 'web', 'read', self::PARTNER], [$claims->sub, $claims->client_id, $claims->scope, $claims->aud]);
        self::assertLessThanOrEqual(100, $made->expiresIn);
        $elsewhere = $tokens->issue('u', 'web', 'billing')->token;
        self::assertRefused('invalid_token', 'audience_mismatch', fn() => $way->exchange($elsewhere, self::PARTNER));
        self::assertRefused('invalid_target', 'audience', fn() => $way->exchange($token, 'https://x.example'));
    }

    public function testTokenEndpoint(): void
    {
        $tokens = self::own();
        $handOut = new HandOut($tokens, ['orders'], self::signing(), [self::PARTNER]);
        $endpoint = new TokenEndpoint(self::exchange($tokens), $handOut);
        $form = [
            'grant_type' => 'urn:ietf:params:oauth:grant-type:token-exchange',
            'subject_token' => self::jwt(),
            'subject_token_type' => self::FORM . 'jwt',
            'audience' => 'orders',
            'scope' => 'read',
        ];
        $answer = $endpoint->answer(http_build_query($form));
        self::assertSame([200, 'read'], [$answer->status, $answer->body['scope']]);
        $out = $endpoint->answer(http_build_query([
            'subject_token' => $answer->body['access_token'],
            'subject_token_type' => self::FORM . 'access_token',
            'requested_token_type' => self::FORM . 'jwt',
            'audience' => self::PARTNER,
        ] + $form));
        self::assertStringStartsWith('eyJ', $out->body['access_token']);
        foreach ([
            ['subject_token', 'nonsense', 'invalid_grant'],
            ['subject_token_type', self::FORM . 'id_token', 'invalid_grant'],
            ['audience', 'billing', 'invalid_target'],
            ['scope', 'admin', 'invalid_scope'],
            ['grant_type', 'password', 'invalid_request'],
            ['actor_token', 'x', 'invalid_request'],
            ['resource', 'orders', 'invalid_request'],
            ['requested_token_type', self::FORM . 'refresh_token', 'invalid_request'],
        ] as [$name, $value, $error]) {
            $answer = $endpoint->answer(http_build_query([$name => $value] + $form));
            self::assertSame([400, ['error' => $error]], [$answer->status, $answer->body], "$name=$value");
        }
        foreach ([http_build_query($form) . '&scope=admin', '', '=&=', 'a'] as $body) {
            self::assertSame(['error' => 'invalid_request'], $endpoint->answer($body)->body);
        }
        self::assertSame(['error' => 'invalid_request'], (new TokenEndpoint(handOut: $handOut))->answer(http_build_query($form))->body);
    }

    public function testClaimsAndRulesOfYourOwnCannotReplaceThoseOfTheToken(): void
    {
        $tokens = self::own();
        $token = $tokens->issue('u', 'web', 'billing', 'read')->token;
        $loose = new Rules(allowAnyIssuer: true, allowAnyAudience: true, now: 0);
        self::assertRefused('invalid_token', 'audience_mismatch', fn() => $tokens->verify($token, 'orders', rules: $loose));
        self::assertRefused('insufficient_scope', 'scope', fn() => $tokens->verify($token, 'billing', 'write'));
        self::assertSame('u', $tokens->verify($token, ['orders', 'billing'])['sub']);
        self::assertRefused('invalid_token', 'audience_mismatch', fn() => $tokens->verify($token, ['orders', 'api']));
        self::assertMistake(fn() => $tokens->verify($token, []));
        self::assertMistake(fn() => $tokens->issue('u', 'web', 'billing', claims: ['sub' => 'admin']));
        self::assertRefused('invalid_token', 'expired', fn() => $tokens->issue('u', 'web', 'billing', notAfter: 1));
    }

    public function testATiedAccessTokenOpensWithItsProof(): void
    {
        $tokens = self::own();
        $key = LocalKey::generate();
        $token = $tokens->issue('u', 'web', 'orders', cnf: $key->toPaserk())->token;
        self::assertRefused('invalid_token', 'missing_proof', fn() => $tokens->verify($token, 'orders'));
        $request = new Request('GET', 'https://orders.example/1');
        $proof = Holder::prove($key, $request, $token, 'p-1');
        $rules = new Rules(proof: $proof, request: $request, proofReplay: fn(): bool => true);
        self::assertSame('u', $tokens->verify($token, 'orders', rules: $rules)['sub']);
    }

    public function testSigningInNeedsTheNonceOfTheLogin(): void
    {
        $google = self::issuer(accepts: Kind::IdToken, audience: 'client-1', type: 'at+jwt', scopes: fn(array $claims): array => [$claims['role']]);
        $signIn = new Exchange(new JwtVerifier([$google]), self::own(), ['orders']);
        $token = JWT::encode(
            ['iss' => self::LOGIN, 'aud' => 'client-1', 'sub' => 'u', 'nonce' => 'n', 'role' => 'ops', 'exp' => time() + 60],
            self::private(),
            'RS256',
            '1',
            ['typ' => 'at+jwt'],
        );
        self::assertRefused('invalid_token', 'nonce', fn() => $signIn->exchange($token, 'orders'));
        self::assertSame('ops', $signIn->exchange($token, 'orders', nonce: 'n')->scope);
    }

    public function testTokensStayOutOfStackTraces(): void
    {
        try {
            self::exchange()->exchange('a.b.c', 'orders');
        } catch (\Throwable $error) {
            self::assertStringNotContainsString('a.b.c', print_r($error->getTrace(), true));
        }
    }
}
