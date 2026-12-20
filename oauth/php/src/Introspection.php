<?php

declare(strict_types=1);

namespace Cb2\OAuth;

/** Way 2: what the login server answers to a service that asks about a token (RFC 7662). */
final readonly class Introspection
{
    private const SHOWN = ['iss', 'sub', 'aud', 'jti', 'client_id', 'scope'];

    public function __construct(private AccessTokens $tokens) {}

    /**
     * The JSON of the answer.
     *
     * @param string $audience the service that asks, which you have
     *        authenticated; a token for another one is not active to it
     * @return array<string, mixed>
     */
    public function answer(#[\SensitiveParameter] string $token, string $audience): array
    {
        try {
            $claims = $this->tokens->verify($token, $audience);
        } catch (OAuthException $refusal) {
            if ($refusal->error === 'invalid_token') {
                return ['active' => false];
            }
            throw $refusal;
        }
        return ['active' => true, 'token_type' => 'Bearer']
            + array_intersect_key($claims, array_flip(self::SHOWN))
            + ['exp' => Times::seconds($claims, 'exp'), 'iat' => Times::seconds($claims, 'iat')];
    }
}
