package com.cipherbird.cb2.oauth;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * A token before it is made, for a {@link Change} to alter. What it cannot
 * alter is who makes the token, for whom it is, and that it ends with the old
 * one.
 */
public final class Draft {
    private final boolean jwt;
    private final String audience;
    private final Map<String, Object> claims = new LinkedHashMap<>();
    private String subject;
    private String clientId;
    private List<String> scope = List.of();
    private Long lifetime;

    Draft(boolean jwt, String audience, String subject, String clientId) {
        this.jwt = jwt;
        this.audience = audience;
        this.subject = subject;
        this.clientId = clientId;
    }

    /**
     * Whether it becomes a JWT, and not a cb2 token.
     *
     * @return true for a JWT
     */
    public boolean isJwt() {
        return jwt;
    }

    /**
     * The service or partner it is for.
     *
     * @return the audience
     */
    public String audience() {
        return audience;
    }

    /**
     * The user.
     *
     * @return the subject
     */
    public String subject() {
        return subject;
    }

    /**
     * Sets the user.
     *
     * @param value the subject
     * @return this
     */
    public Draft subject(String value) {
        this.subject = value;
        return this;
    }

    /**
     * The client the token is given to.
     *
     * @return its id
     */
    public String clientId() {
        return clientId;
    }

    /**
     * Sets the client the token is given to.
     *
     * @param value its id
     * @return this
     */
    public Draft clientId(String value) {
        this.clientId = value;
        return this;
    }

    /**
     * What the token allows.
     *
     * @return the names
     */
    public List<String> scope() {
        return scope;
    }

    /**
     * Sets what the token allows.
     *
     * @param names the names
     * @return this
     */
    public Draft scope(List<String> names) {
        this.scope = List.copyOf(names);
        return this;
    }

    /**
     * How long it lives.
     *
     * @return the seconds, or null for the usual
     */
    public Long lifetime() {
        return lifetime;
    }

    /**
     * Sets how long it lives.
     *
     * @param seconds the seconds, or null for the usual
     * @return this
     */
    public Draft lifetime(Long seconds) {
        this.lifetime = seconds;
        return this;
    }

    /**
     * Claims of your own.
     *
     * @return the claims, to look at
     */
    public Map<String, Object> claims() {
        return Collections.unmodifiableMap(claims);
    }

    /**
     * Sets a claim of your own.
     *
     * @param name its name, which is none of those the token has anyway
     * @param value what Nimbus can write as JSON, or null to take it out
     * @return this
     */
    public Draft claim(String name, Object value) {
        if (Grant.OWN.contains(name)) {
            throw new IllegalArgumentException(name + " is not a claim of your own");
        }
        if (value == null) {
            claims.remove(name);
            return this;
        }
        claims.put(name, value);
        return this;
    }

    Draft changed(Map<String, Object> old, Change... changes) {
        Map<String, Object> seen = Collections.unmodifiableMap(old);
        for (Change change : changes) {
            if (change != null) {
                change.change(this, seen);
            }
        }
        if (!Json.isText(subject)) {
            throw new IllegalArgumentException("a token needs a subject");
        }
        return this;
    }

    String scopeText() {
        return String.join(" ", Scopes.names(String.join(" ", scope)));
    }

    Grant grant() {
        Grant grant = new Grant(subject, clientId, audience).scope(scopeText());
        grant.lifetime = lifetime;
        claims.forEach(grant::claim);
        return grant;
    }
}
