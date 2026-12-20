<?php

declare(strict_types=1);

namespace Cb2\OAuth;

use Cb2\Cb2Exception;
use Cb2\LocalKey;
use Cb2\Rules;
use Cb2\Token;

/** Issues and checks OAuth access tokens in the cb2 format. */
final readonly class AccessTokens
{
    /** Bound into every access token of this package, so that no other cb2 token passes for one. */
    private const IMPLICIT = 'cb2-oauth access token';
    private const OWN = ['iss', 'sub', 'aud', 'exp', 'nbf', 'iat', 'jti', 'cnf', 'client_id', 'scope'];
    private const MISTAKES = ['argument', 'rules_incomplete', 'internal', 'unavailable'];

    /** @var \Closure(): int */
    private \Closure $clock;

    /**
     * @param int $lifetime of new tokens, in seconds
     * @param (\Closure(): int)|null $clock gives Unix seconds, for tests
     */
    public function __construct(
        private string $issuer,
        private Keys $keys,
        private int $lifetime = 900,
        ?\Closure $clock = null,
    ) {
        if ($issuer === '') {
            throw new \InvalidArgumentException('an issuer is required');
        }
        $this->clock = $clock ?? time(...);
    }

    /**
     * Makes an access token for one service.
     *
     * @param string $scope names separated by a space
     * @param int|null $lifetime in seconds, when it is not the usual one
     * @param int|null $notAfter a time in Unix seconds it may not outlive
     * @param string|null $cnf the key of the client it is tied to
     * @param array<string, mixed> $claims of your own
     */
    public function issue(
        string $subject,
        string $clientId,
        string $audience,
        string $scope = '',
        ?int $lifetime = null,
        ?int $notAfter = null,
        #[\SensitiveParameter] ?string $cnf = null,
        array $claims = [],
    ): Issued {
        $taken = array_intersect(self::OWN, array_keys($claims));
        if ($taken !== []) {
            throw new \InvalidArgumentException(reset($taken) . ' is not a claim of your own');
        }
        $at = ($this->clock)();
        $end = min($at + ($lifetime ?? $this->lifetime), $notAfter ?? PHP_INT_MAX);
        if ($end <= $at) {
            throw new OAuthException('invalid_token', 'expired');
        }
        $names = implode(' ', Scope::names($scope));
        $own = [
            'iss' => $this->issuer,
            'sub' => $subject,
            'aud' => $audience,
            'exp' => gmdate(DATE_RFC3339, $end),
            'iat' => gmdate(DATE_RFC3339, $at),
            'jti' => Uuid::make(),
            'client_id' => $clientId,
            'cnf' => $cnf,
            'scope' => $names === '' ? null : $names,
        ];
        $body = array_filter($own, fn(?string $value): bool => $value !== null) + $claims;
        $key = $this->keys->current();
        $token = $key instanceof LocalKey
            ? Token::seal($key, $body, self::IMPLICIT)
            : Token::sign($key, $body, self::IMPLICIT);
        return new Issued($token, $end - $at, $names);
    }

    /**
     * Opens an access token made for a service and gives its claims.
     *
     * @param string|list<string> $audience the name of the service, or several
     * @param string $scope names the token must allow
     * @param Rules|null $rules more rules, such as the proof of a token tied to
     *        a client; the issuer, the audience and the time in them are not used
     * @return array<string, mixed>
     */
    public function verify(
        #[\SensitiveParameter] string $token,
        string|array $audience,
        string $scope = '',
        ?Rules $rules = null,
    ): array {
        $audiences = array_values(array_filter((array) $audience, fn(string $name): bool => $name !== ''));
        if ($audiences === []) {
            throw new \InvalidArgumentException('an audience is required');
        }
        $claims = $this->open($token, $this->expecting($audiences, $rules ?? new Rules()));
        if (!in_array($claims['aud'] ?? null, $audiences, true)) {
            throw new OAuthException('invalid_token', 'audience_mismatch');
        }
        $has = Scope::names(is_string($claims['scope'] ?? null) ? $claims['scope'] : '');
        if (array_diff(Scope::names($scope), $has) !== []) {
            throw new OAuthException('insufficient_scope', 'scope');
        }
        return $claims;
    }

    /**
     * The rules given, with the issuer, the audiences and the time of this object.
     *
     * @param non-empty-list<string> $audiences
     */
    private function expecting(array $audiences, Rules $given): Rules
    {
        $one = count($audiences) === 1;
        return new Rules(
            issuer: $this->issuer,
            audience: $one ? $audiences[0] : null,
            subject: $given->subject,
            allowAnyAudience: !$one,
            requireExp: $given->requireExp,
            now: ($this->clock)(),
            clockSkew: $given->clockSkew,
            maxLifetime: $given->maxLifetime,
            maxTokenBytes: $given->maxTokenBytes,
            replay: $given->replay,
            seenJti: $given->seenJti,
            requireCnf: $given->requireCnf,
            ignoreCnf: $given->ignoreCnf,
            proof: $given->proof,
            request: $given->request,
            proofLifetime: $given->proofLifetime,
            proofReplay: $given->proofReplay,
            proofSeenJti: $given->proofSeenJti,
        );
    }

    /** @return array<string, mixed> */
    private function open(#[\SensitiveParameter] string $token, Rules $rules): array
    {
        try {
            $id = Token::peekKeyId($token);
            $key = $id === null ? null : $this->keys->find($id);
            if ($key === null) {
                throw new OAuthException('invalid_token', 'invalid');
            }
            /** @var array<string, mixed> */
            return $key instanceof LocalKey
                ? Token::open($key, $token, $rules, self::IMPLICIT)
                : Token::verify($key, $token, $rules, self::IMPLICIT);
        } catch (Cb2Exception $cause) {
            if (in_array($cause->name, self::MISTAKES, true)) {
                throw $cause;
            }
            throw new OAuthException('invalid_token', $cause->name, $cause);
        }
    }
}
