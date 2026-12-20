<?php

declare(strict_types=1);

namespace Cb2\OAuth;

use Firebase\JWT\BeforeValidException;
use Firebase\JWT\ExpiredException;
use Firebase\JWT\JWT;
use Psr\SimpleCache\CacheInterface;

/** Checks the tokens of the providers you name, in the order docs/OAUTH.md gives. */
final class JwtVerifier
{
    private const MAX_LENGTH = 16_384;
    private const ACCESS_TOKEN = 'at+jwt';

    /** @var array<string, JwtIssuer> */
    private array $issuers = [];

    /** @var array<string, RemoteKeys> */
    private array $remote = [];

    /** @var \Closure(): int */
    private readonly \Closure $clock;

    /**
     * @param list<JwtIssuer> $issuers
     * @param CacheInterface|null $cache keeps the providers' keys between
     *        requests; required for a jwksUri. What is in it is trusted.
     * @param int $clockSkew how many seconds clocks may differ
     * @param (\Closure(): int)|null $clock gives Unix seconds, for tests
     */
    public function __construct(
        array $issuers,
        ?CacheInterface $cache = null,
        private readonly int $clockSkew = 0,
        ?\Closure $clock = null,
    ) {
        $this->clock = $clock ?? time(...);
        foreach ($issuers as $given) {
            $this->add($given, $cache, count($issuers) > 1);
        }
        if ($issuers === []) {
            throw new \InvalidArgumentException('name an issuer');
        }
    }

    private function add(JwtIssuer $given, ?CacheInterface $cache, bool $several): void
    {
        $name = $given->issuer;
        if (isset($this->issuers[$name])) {
            throw new \InvalidArgumentException("$name is named twice");
        }
        $names = array_column($this->issuers, 'name');
        $twice = $given->name !== null && in_array($given->name, $names, true);
        if ($twice || ($several && $given->subject === null && $given->name === null)) {
            throw new \InvalidArgumentException(
                'with more than one issuer each needs a name of its own or subject, so that no user of one is taken for a user of another',
            );
        }
        $this->issuers[$name] = $given;
        if ($given->jwksUri === null) {
            return;
        }
        if ($cache === null) {
            throw new \InvalidArgumentException(
                'a jwksUri needs a cache, since PHP forgets between requests and would fetch the keys for each',
            );
        }
        $this->remote[$name] = new RemoteKeys($given->jwksUri, $cache, $this->clock);
    }

    /**
     * What the JWT says.
     *
     * @param bool $proofChecked you checked the proof of a token tied to a client
     * @param string|null $nonce the one sent with the login an ID token is from
     * @param Kind|null $kind the kind of token this has to be, when you know
     */
    public function verify(
        #[\SensitiveParameter] string $token,
        bool $proofChecked = false,
        ?string $nonce = null,
        ?Kind $kind = null,
    ): VerifiedJwt {
        if (strlen($token) > self::MAX_LENGTH) {
            throw self::refuse('too_large');
        }
        [$header, $claims] = self::unverified($token);
        $name = $claims['iss'] ?? null;
        $issuer = is_string($name) ? $this->issuers[$name] ?? null : null;
        if ($issuer === null) {
            throw self::refuse('unknown_issuer');
        }
        $this->signed($token, $header, $issuer, $kind);
        $this->times($claims);
        $audience = $claims['aud'] ?? null;
        if (!in_array($issuer->audience, is_array($audience) ? $audience : [$audience], true)) {
            throw self::refuse('audience');
        }
        $client = $issuer->accepts === Kind::IdToken
            ? self::clientOfIdToken($issuer, $claims, $nonce)
            : self::client($issuer, $claims, $proofChecked);
        $own = ($issuer->name === null ? '' : "$issuer->name|") . self::text($claims, 'sub');
        $subject = $issuer->subject === null ? $own : ($issuer->subject)($claims);
        return new VerifiedJwt($claims, $issuer->issuer, $subject, $client, self::scope($issuer, $claims));
    }

    /**
     * Header and claims, read before the signature is checked only to find out
     * whose key to use.
     *
     * @return array{array<string, mixed>, array<string, mixed>}
     */
    private static function unverified(#[\SensitiveParameter] string $token): array
    {
        if (preg_match('/\A([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)\.[A-Za-z0-9_-]*\z/', $token, $parts) !== 1) {
            throw self::refuse('malformed');
        }
        [$header, $claims] = [self::json($parts[1]), self::json($parts[2])];
        if ($header === null || $claims === null || array_key_exists('crit', $header)) {
            throw self::refuse('malformed');
        }
        return [$header, $claims];
    }

    /** @return array<string, mixed>|null */
    private static function json(#[\SensitiveParameter] string $part): ?array
    {
        $text = (string) base64_decode(strtr($part, '-_', '+/'), true);
        $claims = json_decode($text, true);
        /** @var array<string, mixed>|null */
        return json_decode($text) instanceof \stdClass && is_array($claims) ? $claims : null;
    }

    /**
     * firebase/php-jwt looks at the times after the signature, with a clock of
     * its own. They are checked here afterwards, so when it gets that far the
     * signature is right.
     *
     * @param array<string, mixed> $header
     */
    private function signed(#[\SensitiveParameter] string $token, array $header, JwtIssuer $issuer, ?Kind $kind): void
    {
        $algorithm = $header['alg'] ?? null;
        if (!is_string($algorithm) || !in_array($algorithm, $issuer->algorithms, true)) {
            throw self::refuse('algorithm');
        }
        if (self::type($header['typ'] ?? null) !== self::expectedType($issuer) || ($kind ?? $issuer->accepts) !== $issuer->accepts) {
            throw self::refuse('type');
        }
        $entry = $this->entry($issuer, $header['kid'] ?? null);
        try {
            $key = $entry === null ? null : ProviderKey::read($entry, $issuer->issuer, $algorithm);
            if ($key === null) {
                throw self::refuse('signature');
            }
            JWT::decode($token, $key);
        } catch (ExpiredException | BeforeValidException) {
            return;
        } catch (\Throwable $cause) {
            throw self::refuse('signature', $cause);
        }
    }

    /** @return array<mixed>|null */
    private function entry(JwtIssuer $issuer, mixed $id): ?array
    {
        if (!is_string($id) || $id === '') {
            return null;
        }
        $keys = $issuer->jwks['keys'] ?? [];
        $remote = $this->remote[$issuer->issuer] ?? null;
        return $remote === null ? RemoteKeys::entry(is_array($keys) ? $keys : [], $id) : $remote->find($id);
    }

    /** application/at+jwt and at+jwt are the same type. */
    private static function type(mixed $name): string
    {
        $name = is_string($name) ? strtolower($name) : '';
        return str_starts_with($name, 'application/') ? substr($name, strlen('application/')) : $name;
    }

    private static function expectedType(JwtIssuer $issuer): string
    {
        return self::type($issuer->type ?? ($issuer->accepts === Kind::IdToken ? 'JWT' : self::ACCESS_TOKEN));
    }

    /** @param array<string, mixed> $claims */
    private function times(array $claims): void
    {
        $at = ($this->clock)();
        $end = self::time($claims, 'exp');
        if ($end === null || $end + $this->clockSkew <= $at) {
            throw self::refuse('expired');
        }
        $start = self::time($claims, 'nbf');
        if (array_key_exists('nbf', $claims) && ($start === null || $start - $this->clockSkew > $at)) {
            throw self::refuse('not_yet_valid');
        }
    }

    /** @param array<string, mixed> $claims */
    private static function time(array $claims, string $name): int|float|null
    {
        $value = $claims[$name] ?? null;
        return is_int($value) || (is_float($value) && is_finite($value)) ? $value : null;
    }

    /** @param array<string, mixed> $claims */
    private static function text(array $claims, string $name): ?string
    {
        $value = $claims[$name] ?? null;
        return is_string($value) && $value !== '' ? $value : null;
    }

    /**
     * The client an access token was given to.
     *
     * @param array<string, mixed> $claims
     */
    private static function client(JwtIssuer $issuer, array $claims, bool $proofChecked): string
    {
        $marks = ['nonce' => 0, 'at_hash' => 0, 'c_hash' => 0, 's_hash' => 0];
        $marked = ($claims['typ'] ?? null) === 'ID' || array_intersect_key($claims, $marks) !== [];
        if ($marked && self::expectedType($issuer) !== self::ACCESS_TOKEN) {
            throw self::refuse('id_token');
        }
        $client = self::text($claims, 'client_id') ?? self::text($claims, 'azp')
            ?? self::text($claims, 'appid') ?? self::text($claims, 'cid');
        if ($client === null || self::text($claims, 'sub') === null) {
            throw self::refuse('missing_claim');
        }
        if (array_key_exists('cnf', $claims) && !$proofChecked) {
            throw self::refuse('sender_constrained');
        }
        return $client;
    }

    /**
     * The client a user signed in to.
     *
     * @param array<string, mixed> $claims
     */
    private static function clientOfIdToken(JwtIssuer $issuer, array $claims, ?string $nonce): string
    {
        $several = is_array($claims['aud'] ?? null) && count($claims['aud']) > 1;
        $client = array_key_exists('azp', $claims) ? $claims['azp'] : ($several ? null : $issuer->audience);
        if (!is_string($client) || !in_array($client, [$issuer->audience, ...$issuer->clients], true)) {
            throw self::refuse('client');
        }
        $bearer = ($claims['typ'] ?? null) === 'Bearer';
        if ($bearer || array_key_exists('scope', $claims) || array_key_exists('scp', $claims)) {
            throw self::refuse('access_token');
        }
        if (($claims['nonce'] ?? null) !== $nonce) {
            throw self::refuse('nonce');
        }
        if (self::text($claims, 'sub') === null) {
            throw self::refuse('missing_claim');
        }
        if (array_key_exists('cnf', $claims)) {
            throw self::refuse('sender_constrained');
        }
        return $client;
    }

    /**
     * The scopes the token has, or for an ID token those this issuer is given.
     *
     * @param array<string, mixed> $claims
     * @return list<string>
     */
    private static function scope(JwtIssuer $issuer, array $claims): array
    {
        if ($issuer->accepts === Kind::IdToken) {
            return $issuer->scopes instanceof \Closure ? ($issuer->scopes)($claims) : $issuer->scopes;
        }
        $scope = $claims['scope'] ?? $claims['scp'] ?? '';
        $names = is_array($scope) ? array_filter($scope, is_string(...)) : [is_string($scope) ? $scope : ''];
        return Scope::names(implode(' ', $names));
    }

    private static function refuse(string $reason, ?\Throwable $cause = null): OAuthException
    {
        return $cause instanceof OAuthException ? $cause : new OAuthException('invalid_token', $reason, $cause);
    }
}
