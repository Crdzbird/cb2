package com.cipherbird.cb2.oauth;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Way 1: swaps the JWT of a login provider for a cb2 access token of your own. */
public final class Exchange {
    private final JwtVerifier jwts;
    private final AccessTokens tokens;
    private final Map<String, Service> services;
    private final List<String> copy;
    private Change change;

    /**
     * An exchange.
     *
     * @param jwts checks the JWTs
     * @param tokens issues the cb2 tokens
     * @param services the services tokens may be for, by name; see {@link Service#named}
     * @param copy the names of claims to take along
     */
    public Exchange(JwtVerifier jwts, AccessTokens tokens, Map<String, Service> services, String... copy) {
        this.jwts = jwts;
        this.tokens = tokens;
        this.services = Service.required(services);
        this.copy = List.of(copy);
    }

    /**
     * Sets what sees every token before it is made, and may alter it. Set it before the first use.
     *
     * @param every the change
     * @return this
     */
    public Exchange change(Change every) {
        this.change = every;
        return this;
    }

    /**
     * Swaps a JWT.
     *
     * @param jwt the JWT
     * @param audience the service the new token is for
     * @return the new token
     * @throws OAuthException when it is refused
     */
    public Issued exchange(String jwt, String audience) {
        return exchange(jwt, audience, null, JwtChecks.none());
    }

    /**
     * Swaps a JWT.
     *
     * @param jwt the JWT
     * @param audience the service the new token is for
     * @param scope fewer scopes than the JWT has, separated by one space, or null for all
     * @param checks what you know about the JWT
     * @return the new token
     * @throws OAuthException when it is refused
     */
    public Issued exchange(String jwt, String audience, String scope, JwtChecks checks) {
        return swap(jwt, audience, scope, checks, null);
    }

    Issued swap(String jwt, String audience, String scope, JwtChecks checks, Change only) {
        Service service = Service.in(services, audience);
        VerifiedJwt old = jwts.verify(jwt, checks);
        Draft draft = new Draft(false, audience, old.subject(), old.clientId())
                .scope(Scopes.narrow(old.scope(), scope, service.scopes()))
                .lifetime(service.lifetime());
        copy.stream().filter(old.claims()::containsKey).forEach(name -> draft.claim(name, old.claims().get(name)));
        return tokens.issue(draft.changed(old.claims(), change, only).grant()
                .notAfter((long) Math.floor(((Number) old.claims().get("exp")).doubleValue()))
                .claim("origin", origin(old)));
    }

    private static Map<String, Object> origin(VerifiedJwt old) {
        Map<String, Object> origin = new LinkedHashMap<>();
        origin.put("iss", old.issuer());
        if (old.claims().get("jti") instanceof String id) {
            origin.put("jti", id);
        }
        return origin;
    }
}
