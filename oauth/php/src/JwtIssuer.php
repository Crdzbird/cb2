<?php

declare(strict_types=1);

namespace Cb2\OAuth;

/**
 * A provider whose tokens are accepted.
 *
 * For ID tokens only: clients are other clients of yours that may stand in
 * azp, such as a phone app, and scopes is what a user who signed in gets.
 */
final readonly class JwtIssuer
{
    /**
     * @param string $issuer its exact iss
     * @param string $audience what it writes into aud: the name of your
     *        service, or for ID tokens the id of your client
     * @param list<string> $algorithms the signatures accepted, such as ['RS256']
     * @param string|null $jwksUri the address of its keys: https, or http on this computer
     * @param array<mixed>|null $jwks the keys themselves, in place of the address
     * @param Kind $accepts which of its tokens are taken; IdToken is for signing in
     * @param string|null $type their typ, by default at+jwt, and JWT for ID tokens
     * @param (\Closure(array<string, mixed>): string)|null $subject makes the
     *        subject of your token itself, out of the claims
     * @param list<string> $clients
     * @param list<string>|(\Closure(array<string, mixed>): list<string>) $scopes
     * @param string|null $name goes before its users, as in google|123, so that
     *        no user of one provider is taken for a user of another. With more
     *        than one issuer each needs a name of its own or subject
     */
    public function __construct(
        public string $issuer,
        public string $audience,
        public array $algorithms,
        public ?string $jwksUri = null,
        public ?array $jwks = null,
        public Kind $accepts = Kind::AccessToken,
        public ?string $type = null,
        public ?\Closure $subject = null,
        public array $clients = [],
        public array|\Closure $scopes = [],
        public ?string $name = null,
    ) {
        if ($issuer === '' || $audience === '') {
            throw new \InvalidArgumentException('an issuer needs its name and an audience');
        }
        ProviderKey::require($algorithms);
        if (($jwks === null) === ($jwksUri === null)) {
            throw new \InvalidArgumentException("$issuer needs either jwks or jwksUri");
        }
        if ($jwks !== null && !is_array($jwks['keys'] ?? null)) {
            throw new \InvalidArgumentException("the jwks of $issuer is no JSON Web Key Set");
        }
        if ($accepts === Kind::AccessToken && ($clients !== [] || $scopes !== [])) {
            throw new \InvalidArgumentException('clients and scopes are for an issuer that accepts ID tokens');
        }
    }
}
