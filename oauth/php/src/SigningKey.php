<?php

declare(strict_types=1);

namespace Cb2\OAuth;

/** The key pair your JWTs are signed with, made for this alone. */
final readonly class SigningKey
{
    /**
     * @param string|\OpenSSLAsymmetricKey $key a private key: a PEM text, or for EdDSA what sodium makes, in base64
     * @param string $id its id in your JSON Web Key Set
     * @param string $algorithm such as ES256
     */
    public function __construct(
        #[\SensitiveParameter] public string|\OpenSSLAsymmetricKey $key,
        public string $id,
        public string $algorithm,
    ) {}

    /**
     * The public half as an entry of a JSON Web Key Set.
     *
     * @internal
     * @return array<string, string>
     */
    public function publicHalf(): array
    {
        $about = ['kid' => $this->id, 'alg' => $this->algorithm, 'use' => 'sig'];
        $text = fn(string $bytes): string => rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
        if ($this->algorithm === 'EdDSA' && is_string($this->key)) {
            $secret = (string) base64_decode($this->key, true);
            if (strlen($secret) === SODIUM_CRYPTO_SIGN_SECRETKEYBYTES) {
                return ['kty' => 'OKP', 'crv' => 'Ed25519', 'x' => $text(sodium_crypto_sign_publickey_from_secretkey($secret))] + $about;
            }
        }
        $private = openssl_pkey_get_private($this->key);
        $key = $private === false ? false : openssl_pkey_get_details($private);
        $ec = is_array($key) && is_array($key['ec'] ?? null) ? $key['ec'] : [];
        $rsa = is_array($key) && is_array($key['rsa'] ?? null) ? $key['rsa'] : [];
        $curve = ['prime256v1' => 'P-256', 'secp384r1' => 'P-384'];
        $name = is_string($ec['curve_name'] ?? null) ? $ec['curve_name'] : '';
        if (is_string($ec['x'] ?? null) && is_string($ec['y'] ?? null) && isset($curve[$name])) {
            $length = $name === 'prime256v1' ? 32 : 48;
            $number = fn(string $bytes): string => $text(str_pad($bytes, $length, "\0", STR_PAD_LEFT));
            return ['kty' => 'EC', 'crv' => $curve[$name], 'x' => $number($ec['x']), 'y' => $number($ec['y'])] + $about;
        }
        if (is_string($rsa['n'] ?? null) && is_string($rsa['e'] ?? null)) {
            return ['kty' => 'RSA', 'n' => $text($rsa['n']), 'e' => $text($rsa['e'])] + $about;
        }
        throw new \InvalidArgumentException('the signing key does not give its public half');
    }
}
