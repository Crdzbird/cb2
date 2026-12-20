<?php

declare(strict_types=1);

namespace Cb2\OAuth;

/**
 * Ways 1 and 3 at a token endpoint (RFC 8693). With both of them
 * requested_token_type chooses.
 */
final readonly class TokenEndpoint
{
    private const GRANT = 'urn:ietf:params:oauth:grant-type:token-exchange';
    private const TYPE = 'urn:ietf:params:oauth:token-type:';

    public function __construct(private ?Exchange $exchange = null, private ?HandOut $handOut = null) {}

    /**
     * Answers the body of a request, as file_get_contents('php://input') gives
     * it. You have authenticated the client before.
     *
     * @param string|null $nonce the one of the login an ID token is from
     */
    public function answer(#[\SensitiveParameter] string $body, ?string $nonce = null): Answer
    {
        try {
            $values = self::parameters($body);
            $asked = $values['requested_token_type'] ?? self::TYPE . 'access_token';
            $made = $this->swap($values, $asked, $nonce);
        } catch (OAuthException $refusal) {
            $error = $refusal->error === 'invalid_token' ? 'invalid_grant' : $refusal->error;
            return new Answer($error === 'temporarily_unavailable' ? 503 : 400, ['error' => $error], $refusal);
        }
        return new Answer(200, [
            'access_token' => $made->token,
            'issued_token_type' => $asked,
            'token_type' => 'Bearer',
            'expires_in' => $made->expiresIn,
        ] + ($made->scope === '' ? [] : ['scope' => $made->scope]));
    }

    /**
     * PHP's own reading of a form keeps the last of two equal names and changes
     * some names, so the body is read here.
     *
     * @return array<string, string>
     */
    private static function parameters(#[\SensitiveParameter] string $body): array
    {
        $values = [];
        foreach (array_filter(explode('&', $body), fn(string $pair): bool => $pair !== '') as $pair) {
            [$name, $value] = array_map(urldecode(...), explode('=', $pair, 2)) + [1 => ''];
            if (isset($values[$name])) {
                throw new OAuthException('invalid_request', 'parameters');
            }
            $values[$name] = $value;
        }
        $wrong = isset($values['actor_token']) || isset($values['audience'], $values['resource']);
        if ($wrong || ($values['grant_type'] ?? '') !== self::GRANT || ($values['subject_token'] ?? '') === '') {
            throw new OAuthException('invalid_request', 'parameters');
        }
        return $values;
    }

    /** @param array<string, string> $values */
    private function swap(#[\SensitiveParameter] array $values, string $asked, ?string $nonce): Issued
    {
        $given = $values['subject_token_type'] ?? '';
        $audience = $values['audience'] ?? $values['resource'] ?? '';
        $scope = $values['scope'] ?? null;
        $out = $asked === self::TYPE . 'jwt' && $given === self::TYPE . 'access_token';
        if ($out && $this->handOut !== null) {
            return $this->handOut->exchange($values['subject_token'], $audience, $scope);
        }
        $kinds = [self::TYPE . 'access_token' => Kind::AccessToken, self::TYPE . 'id_token' => Kind::IdToken, self::TYPE . 'jwt' => null];
        if ($asked !== self::TYPE . 'access_token' || $this->exchange === null || !array_key_exists($given, $kinds)) {
            throw new OAuthException('invalid_request', 'token_type');
        }
        return $this->exchange->exchange($values['subject_token'], $audience, $scope, nonce: $nonce, kind: $kinds[$given]);
    }
}
