<?php

declare(strict_types=1);

namespace Cb2\OAuth;

/**
 * Login providers with what docs/OAUTH.md says about each filled in. For
 * anything that is different for you, give it by name as JwtIssuer has it,
 * such as type: 'at+jwt' or name: 'staff'.
 */
final class Providers
{
    /**
     * Google: its ID tokens, for your client, to sign users in. scopes is what
     * a user who signed in gets.
     */
    public static function google(string $clientId, mixed ...$options): JwtIssuer
    {
        return self::issuer([
            'name' => 'google',
            'issuer' => 'https://accounts.google.com',
            'audience' => $clientId,
            'jwksUri' => 'https://www.googleapis.com/oauth2/v3/certs',
            'accepts' => Kind::IdToken,
        ], $options);
    }

    /** Auth0: the domain of your tenant and the identifier of your API there. */
    public static function auth0(string $domain, string $audience, mixed ...$options): JwtIssuer
    {
        $issuer = 'https://' . rtrim(preg_replace('~\Ahttps://~', '', $domain) ?? '', '/');
        return self::issuer([
            'name' => 'auth0',
            'issuer' => "$issuer/",
            'audience' => $audience,
            'jwksUri' => "$issuer/.well-known/jwks.json",
        ], $options);
    }

    /** Microsoft Entra: one tenant you let in and the client id of your API there. */
    public static function entra(string $tenantId, string $audience, mixed ...$options): JwtIssuer
    {
        $tenant = "https://login.microsoftonline.com/$tenantId";
        return self::issuer([
            'name' => 'entra',
            'issuer' => "$tenant/v2.0",
            'audience' => $audience,
            'jwksUri' => "$tenant/discovery/v2.0/keys",
        ], $options);
    }

    /** Keycloak: the address of the realm and the audience its mapper adds for your service. */
    public static function keycloak(string $realm, string $audience, mixed ...$options): JwtIssuer
    {
        $issuer = rtrim($realm, '/');
        return self::issuer([
            'name' => 'keycloak',
            'issuer' => $issuer,
            'audience' => $audience,
            'jwksUri' => "$issuer/protocol/openid-connect/certs",
        ], $options);
    }

    /**
     * @param array<string, mixed> $settings
     * @param array<mixed> $options
     */
    private static function issuer(array $settings, array $options): JwtIssuer
    {
        if (isset($options['jwks'])) {
            $settings['jwksUri'] = null;
        }
        /** @phpstan-ignore argument.type */
        return new JwtIssuer(...array_replace(['algorithms' => ['RS256'], 'type' => 'JWT'], $settings, $options));
    }
}
