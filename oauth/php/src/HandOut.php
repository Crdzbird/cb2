<?php

declare(strict_types=1);

namespace Cb2\OAuth;

use Cb2\Rules;
use Firebase\JWT\JWT;

/** Way 3: swaps a cb2 access token for a short JWT that an outside service understands. */
final readonly class HandOut
{
    private Services $services;

    /** @var \Closure(): int */
    private \Closure $clock;

    /**
     * @param list<string> $accepts the audiences whose tokens may be swapped
     * @param array<int|string, string|Service> $audiences the outside services:
     *        names, or a Service under its name
     * @param list<string> $copy names of claims to take along
     * @param int $lifetime of the JWTs, in seconds
     * @param (\Closure(Draft, array<string, mixed>): mixed)|null $change may
     *        alter a JWT before it is made
     * @param (\Closure(): int)|null $clock gives Unix seconds, for tests
     */
    public function __construct(
        private AccessTokens $tokens,
        private array $accepts,
        private Signing $signing,
        array $audiences,
        private array $copy = [],
        private int $lifetime = 300,
        ?\Closure $clock = null,
        private ?\Closure $change = null,
    ) {
        if ($accepts === []) {
            throw new \InvalidArgumentException('name the audiences whose tokens may be swapped');
        }
        $this->services = new Services($audiences);
        $this->clock = $clock ?? time(...);
    }

    /**
     * The JWT.
     *
     * @param string $audience the outside service it is for
     * @param string|null $scope fewer scopes than the cb2 token has
     * @param Rules|null $rules the proof of a token tied to a client
     * @param (\Closure(Draft, array<string, mixed>): mixed)|null $change alters this one JWT
     */
    public function exchange(
        #[\SensitiveParameter] string $token,
        string $audience,
        ?string $scope = null,
        ?Rules $rules = null,
        ?\Closure $change = null,
    ): Issued {
        $service = $this->services->get($audience);
        $old = $this->tokens->verify($token, $this->accepts, rules: $rules);
        $text = fn(string $name): string => is_string($old[$name] ?? null) ? $old[$name] : '';
        $draft = new Draft(
            true,
            $audience,
            $text('sub'),
            $text('client_id'),
            Scope::names(Scope::narrow(Scope::names($text('scope')), $scope, $service->scopes)),
            $service->lifetime,
            array_intersect_key($old, array_flip($this->copy)),
        );
        $draft->changed($old, $this->change, $change);
        $at = ($this->clock)();
        $end = min($at + ($draft->lifetime ?? $this->lifetime), Times::seconds($old, 'exp'));
        if ($end <= $at) {
            throw new OAuthException('invalid_token', 'expired');
        }
        $names = implode(' ', $draft->scope);
        $claims = [
            'iss' => $this->signing->issuer,
            'sub' => $draft->subject,
            'aud' => $audience,
            'exp' => $end,
            'iat' => $at,
            'jti' => Uuid::make(),
            'client_id' => $draft->clientId,
        ] + ($names === '' ? [] : ['scope' => $names]) + $draft->claims;
        $jwt = JWT::encode($claims, $this->signing->key, $this->signing->algorithm, $this->signing->keyId, ['typ' => 'at+jwt']);
        return new Issued($jwt, $end - $at, $names);
    }
}
