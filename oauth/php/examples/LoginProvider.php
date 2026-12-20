<?php

declare(strict_types=1);

use Firebase\JWT\JWT;

/**
 * Stands in for Google, Auth0, Entra or Keycloak, so that the example runs
 * without an account. A real provider signs the user in, makes the JWT and
 * publishes its keys; your server does none of this.
 */
final class LoginProvider
{
    private OpenSSLAsymmetricKey $private;

    /** @var array<string, mixed> */
    public array $keys;

    public function __construct()
    {
        $this->private = newKey();
        $point = openssl_pkey_get_details($this->private)['ec'];
        $text = fn(string $number): string => JWT::urlsafeB64Encode(str_pad($number, 32, "\0", STR_PAD_LEFT));
        $public = ['kty' => 'EC', 'crv' => 'P-256', 'x' => $text($point['x']), 'y' => $text($point['y'])];
        $this->keys = ['keys' => [$public + ['kid' => 'login-1', 'alg' => 'ES256']]];
    }

    public function signIn(string $user): string
    {
        return JWT::encode([
            'iss' => 'https://login.example',
            'aud' => 'my-api',
            'sub' => $user,
            'client_id' => 'web',
            'scope' => 'read write',
            'exp' => time() + 600,
        ], $this->private, 'ES256', 'login-1', ['typ' => 'at+jwt']);
    }
}

function newKey(): OpenSSLAsymmetricKey
{
    return openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
}

/** The claims, unchecked, only to show them. */
function readJwt(string $jwt): array
{
    return json_decode(JWT::urlsafeB64Decode(explode('.', $jwt)[1]), true);
}
