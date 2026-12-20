<?php

declare(strict_types=1);

namespace Cb2\OAuth;

/** Way 1: swaps the JWT of a login provider for a cb2 access token of your own. */
final readonly class Exchange
{
    private Services $services;

    /**
     * @param array<int|string, string|Service> $audiences the services tokens
     *        may be for: names, or a Service under its name
     * @param list<string> $copy names of claims to take along
     * @param (\Closure(Draft, array<string, mixed>): mixed)|null $change may
     *        alter a token before it is made
     */
    public function __construct(
        private JwtVerifier $jwts,
        private AccessTokens $tokens,
        array $audiences,
        private array $copy = [],
        private ?\Closure $change = null,
    ) {
        $this->services = new Services($audiences);
    }

    /**
     * The new token.
     *
     * @param string $audience the service it is for
     * @param string|null $scope fewer scopes than the JWT has
     * @param bool $proofChecked with $nonce and $kind as in JwtVerifier::verify()
     * @param (\Closure(Draft, array<string, mixed>): mixed)|null $change alters this one token
     */
    public function exchange(
        #[\SensitiveParameter] string $token,
        string $audience,
        ?string $scope = null,
        bool $proofChecked = false,
        ?string $nonce = null,
        ?Kind $kind = null,
        ?\Closure $change = null,
    ): Issued {
        $service = $this->services->get($audience);
        $old = $this->jwts->verify($token, $proofChecked, $nonce, $kind);
        $origin = ['iss' => $old->issuer];
        if (is_string($old->claims['jti'] ?? null)) {
            $origin['jti'] = $old->claims['jti'];
        }
        $draft = new Draft(
            false,
            $audience,
            $old->subject,
            $old->clientId,
            Scope::names(Scope::narrow($old->scope, $scope, $service->scopes)),
            $service->lifetime,
            array_intersect_key($old->claims, array_flip($this->copy)),
        );
        $draft->changed($old->claims, $this->change, $change);
        $end = $old->claims['exp'] ?? 0;
        return $this->tokens->issue(
            subject: $draft->subject,
            clientId: $draft->clientId,
            audience: $audience,
            scope: implode(' ', $draft->scope),
            lifetime: $draft->lifetime,
            notAfter: is_int($end) || is_float($end) ? (int) min(floor($end), 2 ** 53) : 0,
            claims: ['origin' => $origin] + $draft->claims,
        );
    }
}
