package com.cipherbird.cb2.oauth;

import com.cipherbird.cb2.Cb2Exception;
import com.cipherbird.cb2.Rules;
import com.cipherbird.cb2.Token;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/** Issues and checks OAuth access tokens in the cb2 format. Safe to share between threads. */
public final class AccessTokens {
    /** Keeps access tokens apart from other cb2 tokens made with the same key. */
    private static final byte[] IMPLICIT = "cb2-oauth access token".getBytes(StandardCharsets.UTF_8);

    private static final Set<String> MISTAKES = Set.of("argument", "rules_incomplete", "internal");
    private static final long LIFETIME = 900;

    private final String issuer;
    private final AccessKeys keys;
    private final Clock clock;

    /**
     * Access tokens of one issuer.
     *
     * @param issuer your issuer
     * @param keys the keys
     */
    public AccessTokens(String issuer, AccessKeys keys) {
        this(issuer, keys, Clock.systemUTC());
    }

    /**
     * Access tokens of one issuer, with a clock of your own.
     *
     * @param issuer your issuer
     * @param keys the keys
     * @param clock the clock
     */
    public AccessTokens(String issuer, AccessKeys keys, Clock clock) {
        if (!Json.isText(issuer)) {
            throw new IllegalArgumentException("an issuer is required");
        }
        this.issuer = issuer;
        this.keys = keys;
        this.clock = clock;
    }

    /**
     * Makes an access token. It lives 15 minutes unless the grant says otherwise.
     *
     * @param grant what it says
     * @return the token
     * @throws OAuthException when it would have ended already
     */
    public Issued issue(Grant grant) {
        long now = clock.instant().getEpochSecond();
        long end = Math.min(now + (grant.lifetime == null ? LIFETIME : grant.lifetime), grant.notAfter);
        if (end <= now) {
            throw OAuthException.token("expired");
        }
        String scope = String.join(" ", Scopes.names(grant.scope));
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("iss", issuer);
        claims.put("sub", grant.subject);
        claims.put("aud", grant.audience);
        claims.put("exp", Instant.ofEpochSecond(end).toString());
        claims.put("iat", Instant.ofEpochSecond(now).toString());
        claims.put("jti", UUID.randomUUID().toString());
        if (grant.cnf != null) {
            claims.put("cnf", grant.cnf);
        }
        claims.put("client_id", grant.clientId);
        if (!scope.isEmpty()) {
            claims.put("scope", scope);
        }
        claims.putAll(grant.claims);
        return new Issued(keys.make(Json.write(claims), IMPLICIT), end - now, scope);
    }

    /**
     * Opens an access token made for a service.
     *
     * @param token the token
     * @param audience the service that checks
     * @return its claims
     * @throws OAuthException when it is refused
     */
    public Map<String, Object> verify(String token, String audience) {
        return verify(token, audience, null, new Rules());
    }

    /**
     * Opens an access token made for a service that needs scopes, or one tied to a client.
     *
     * @param token the token
     * @param audience the service that checks
     * @param scope the scopes the token has to have, separated by one space, or null
     * @param rules new rules for this call, with the proof, request and
     *     replay check of a token tied to a client; issuer, audience and
     *     time are set here
     * @return its claims
     * @throws OAuthException when it is refused
     */
    public Map<String, Object> verify(String token, String audience, String scope, Rules rules) {
        if (!Json.isText(audience)) {
            throw new IllegalArgumentException("an audience is required");
        }
        Map<String, Object> claims = open(token, rules.audience(audience).allowAnyAudience(false));
        if (scope != null && !Scopes.names(claims.get("scope")).containsAll(Scopes.names(scope))) {
            throw new OAuthException("insufficient_scope", "scope", null);
        }
        return claims;
    }

    /** Opens a token made for any of several audiences. */
    Map<String, Object> verifyAny(String token, Collection<String> audiences, Rules rules) {
        Map<String, Object> claims = open(token, rules.audience(null).allowAnyAudience(true));
        if (!audiences.contains(claims.get("aud"))) {
            throw OAuthException.token("audience_mismatch");
        }
        return claims;
    }

    private Map<String, Object> open(String token, Rules rules) {
        AccessKeys.Opener key = key(token);
        rules.issuer(issuer).allowAnyIssuer(false).now(clock.instant().getEpochSecond());
        try {
            return Json.claims(key.open(token, rules, IMPLICIT));
        } catch (Cb2Exception e) {
            if (MISTAKES.contains(e.name())) {
                throw e;
            }
            throw OAuthException.token(e.name(), e);
        }
    }

    private AccessKeys.Opener key(String token) {
        String id = peek(token);
        AccessKeys.Opener key = id == null ? null : keys.find(id);
        if (key == null) {
            throw OAuthException.token("invalid");
        }
        return key;
    }

    private static String peek(String token) {
        try {
            return token == null ? null : Token.peekKeyId(token);
        } catch (Cb2Exception e) {
            throw OAuthException.token("invalid", e);
        }
    }

    static List<String> scopes(Map<String, Object> claims) {
        return Scopes.names(claims.get("scope"));
    }
}
