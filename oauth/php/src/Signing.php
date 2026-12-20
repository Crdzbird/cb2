<?php

declare(strict_types=1);

namespace Cb2\OAuth;

/** How the JWT of way 3 is signed. */
final readonly class Signing
{
    /**
     * @param string $issuer your issuer
     * @param string|\OpenSSLAsymmetricKey $key a private key firebase/php-jwt
     *        takes, of a pair made for this alone
     * @param string $keyId its id in your JSON Web Key Set
     * @param string $algorithm such as ES256
     */
    public function __construct(
        public string $issuer,
        #[\SensitiveParameter] public string|\OpenSSLAsymmetricKey $key,
        public string $keyId,
        public string $algorithm,
    ) {
        if ($issuer === '' || $keyId === '') {
            throw new \InvalidArgumentException('signing needs an issuer and a key id');
        }
        ProviderKey::require([$algorithm]);
    }
}
