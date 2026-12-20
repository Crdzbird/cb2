package com.cipherbird.cb2.oauth;

import com.cipherbird.cb2.Rules;

/** What is special about one call of a {@link Bridge}. Make new ones for each call. */
public final class Options {
    String scope;
    Change change;
    Rules rules = new Rules();
    JwtChecks checks = JwtChecks.none();

    /** Nothing special. */
    public Options() {
    }

    /**
     * Asks for fewer scopes than the old token has, or with
     * {@link Bridge#open} names what the token has to allow.
     *
     * @param names the scopes, separated by one space
     * @return this
     */
    public Options scope(String names) {
        this.scope = names;
        return this;
    }

    /**
     * Alters this one token.
     *
     * @param with the change
     * @return this
     */
    public Options change(Change with) {
        this.change = with;
        return this;
    }

    /**
     * Gives the proof of a cb2 token tied to a client.
     *
     * @param given new rules for this call
     * @return this
     */
    public Options rules(Rules given) {
        this.rules = given;
        return this;
    }

    /**
     * Says what you know about a JWT, such as the nonce of a login.
     *
     * @param known the checks
     * @return this
     */
    public Options checks(JwtChecks known) {
        this.checks = known;
        return this;
    }
}
