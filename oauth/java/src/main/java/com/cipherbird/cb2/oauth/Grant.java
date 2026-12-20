package com.cipherbird.cb2.oauth;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/** What a new access token is to say. */
public final class Grant {
    private static final Set<String> OWN =
            Set.of("iss", "sub", "aud", "exp", "nbf", "iat", "jti", "cnf", "client_id", "scope");

    final String subject;
    final String clientId;
    final String audience;
    final Map<String, Object> claims = new LinkedHashMap<>();
    String scope = "";
    String cnf;
    Long lifetime;
    long notAfter = Long.MAX_VALUE;

    /**
     * A token for one user, one client and one service.
     *
     * @param subject the user
     * @param clientId the client the token is given to
     * @param audience the one service it is for
     */
    public Grant(String subject, String clientId, String audience) {
        this.subject = subject;
        this.clientId = clientId;
        this.audience = audience;
    }

    /**
     * Sets what the token allows.
     *
     * @param names names separated by one space
     * @return this
     */
    public Grant scope(String names) {
        this.scope = names;
        return this;
    }

    /**
     * Sets how long the token lives.
     *
     * @param seconds the seconds
     * @return this
     */
    public Grant lifetime(long seconds) {
        this.lifetime = seconds;
        return this;
    }

    /**
     * Sets a time the token may not outlive.
     *
     * @param unixSeconds the time
     * @return this
     */
    public Grant notAfter(long unixSeconds) {
        this.notAfter = unixSeconds;
        return this;
    }

    /**
     * Ties the token to a client, see docs/SENDER_CONSTRAINT.md.
     *
     * @param key the kcb2 text of the key
     * @return this
     */
    public Grant cnf(String key) {
        this.cnf = key;
        return this;
    }

    /**
     * Adds a claim of your own.
     *
     * @param name its name, which is none of those the token has anyway
     * @param value what Nimbus can write as JSON: text, numbers, booleans, lists and maps
     * @return this
     */
    public Grant claim(String name, Object value) {
        if (OWN.contains(name)) {
            throw new IllegalArgumentException(name + " is not a claim of your own");
        }
        claims.put(name, value);
        return this;
    }
}
