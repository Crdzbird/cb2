package com.cipherbird.cb2.oauth;

import java.net.URI;

/**
 * Login providers with what docs/OAUTH.md says about each filled in. The
 * methods of {@link JwtIssuer} change anything that is different for you.
 */
public final class Providers {
    private static final String RS256 = "RS256";
    private static final String JWT = "JWT";

    private Providers() {
    }

    /**
     * Google: its ID tokens, for your client, to sign users in.
     *
     * @param clientId the id of your client
     * @param scopes what a user who signed in gets
     * @return the provider
     */
    public static JwtIssuer google(String clientId, String... scopes) {
        return JwtIssuer.idTokens("https://accounts.google.com", clientId).named("google").algorithms(RS256)
                .keysAt(URI.create("https://www.googleapis.com/oauth2/v3/certs")).scopes(scopes);
    }

    /**
     * Auth0.
     *
     * @param domain the domain of your tenant
     * @param audience the identifier of your API there
     * @return the provider
     */
    public static JwtIssuer auth0(String domain, String audience) {
        String issuer = "https://" + bare(domain.replaceFirst("^https://", "")) + "/";
        return access("auth0", issuer, audience, issuer + ".well-known/jwks.json");
    }

    /**
     * Microsoft Entra.
     *
     * @param tenantId one tenant you let in
     * @param audience the client id of your API there
     * @return the provider
     */
    public static JwtIssuer entra(String tenantId, String audience) {
        String tenant = "https://login.microsoftonline.com/" + tenantId;
        return access("entra", tenant + "/v2.0", audience, tenant + "/discovery/v2.0/keys");
    }

    /**
     * Keycloak.
     *
     * @param realm the address of the realm
     * @param audience what its audience mapper adds for your service
     * @return the provider
     */
    public static JwtIssuer keycloak(String realm, String audience) {
        String issuer = bare(realm);
        return access("keycloak", issuer, audience, issuer + "/protocol/openid-connect/certs");
    }

    private static JwtIssuer access(String name, String issuer, String audience, String keys) {
        return JwtIssuer.accessTokens(issuer, audience).named(name).algorithms(RS256).keysAt(URI.create(keys)).type(JWT);
    }

    private static String bare(String address) {
        return address.replaceFirst("/+$", "");
    }
}
