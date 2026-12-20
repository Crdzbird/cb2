<?php

declare(strict_types=1);

namespace Cb2\OAuth;

use Firebase\JWT\JWK;
use Firebase\JWT\Key;

/**
 * A public key of a provider in a JSON Web Key Set.
 *
 * @internal
 */
final class ProviderKey
{
    public const ALGORITHMS = ['RS256', 'RS384', 'RS512', 'PS256', 'ES256', 'ES384', 'EdDSA'];

    private const ANY_TENANT = '{tenantid}';
    private const TENANT = '/\A[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\z/';

    /**
     * Throws for an algorithm that is not signed with a key pair, or that needs
     * something PHP does not have here, before any token comes.
     *
     * @param list<string> $algorithms
     */
    public static function require(array $algorithms): void
    {
        $unknown = array_diff($algorithms, self::ALGORITHMS);
        if ($algorithms === [] || $unknown !== []) {
            throw new \InvalidArgumentException('name the algorithms, out of ' . implode(', ', self::ALGORITHMS));
        }
        $rsa = class_exists('phpseclib4\\Crypt\\RSA') || class_exists('phpseclib3\\Crypt\\RSA');
        if (in_array('PS256', $algorithms, true) && !$rsa) {
            throw new \InvalidArgumentException('PS256 needs the package phpseclib/phpseclib');
        }
        if (in_array('EdDSA', $algorithms, true) && !extension_loaded('sodium')) {
            throw new \InvalidArgumentException('EdDSA needs the extension sodium');
        }
    }

    /**
     * The key for signatures of this issuer with this algorithm, or null when
     * the entry is for something else.
     *
     * @param array<mixed> $entry
     */
    public static function read(array $entry, string $issuer, string $algorithm): ?Key
    {
        $possible = match ([$entry['kty'] ?? null, $entry['crv'] ?? null]) {
            ['RSA', null] => ['RS256', 'RS384', 'RS512', 'PS256'],
            ['EC', 'P-256'] => ['ES256'],
            ['EC', 'P-384'] => ['ES384'],
            ['OKP', 'Ed25519'] => ['EdDSA'],
            default => [],
        };
        $named = ($entry['alg'] ?? $algorithm) === $algorithm && ($entry['use'] ?? 'sig') === 'sig';
        if (!$named || !in_array($algorithm, $possible, true) || !self::isFor($entry['issuer'] ?? $issuer, $issuer)) {
            return null;
        }
        return JWK::parseKey(['alg' => $algorithm] + $entry);
    }

    /**
     * Whether a key that says whose it is belongs to this issuer. {tenantid}
     * stands for any tenant of Microsoft Entra.
     */
    private static function isFor(mixed $owner, string $issuer): bool
    {
        if ($owner === $issuer) {
            return true;
        }
        $parts = is_string($owner) ? explode(self::ANY_TENANT, $owner) : [];
        if (count($parts) !== 2 || !str_starts_with($issuer, $parts[0]) || !str_ends_with($issuer, $parts[1])) {
            return false;
        }
        $tenant = substr($issuer, strlen($parts[0]), strlen($issuer) - strlen($parts[0]) - strlen($parts[1]));
        return preg_match(self::TENANT, $tenant) === 1;
    }
}
