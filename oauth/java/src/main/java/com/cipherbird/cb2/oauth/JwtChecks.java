package com.cipherbird.cb2.oauth;

/** What the caller knows about a JWT. {@link #none()} for most. */
public final class JwtChecks {
    boolean proofChecked;
    String nonce;
    Boolean signIn;

    private JwtChecks() {
    }

    /**
     * Nothing special.
     *
     * @return the checks
     */
    public static JwtChecks none() {
        return new JwtChecks();
    }

    /**
     * Says that you checked the proof of a token tied to a client (DPoP or mutual TLS).
     *
     * @return this
     */
    public JwtChecks proofChecked() {
        this.proofChecked = true;
        return this;
    }

    /**
     * Sets the nonce sent with the login an ID token is from.
     *
     * @param value the nonce, or null when none was sent
     * @return this
     */
    public JwtChecks nonce(String value) {
        this.nonce = value;
        return this;
    }

    /**
     * Says that this has to be an ID token.
     *
     * @return this
     */
    public JwtChecks idToken() {
        this.signIn = true;
        return this;
    }

    /**
     * Says that this has to be an access token.
     *
     * @return this
     */
    public JwtChecks accessToken() {
        this.signIn = false;
        return this;
    }
}
