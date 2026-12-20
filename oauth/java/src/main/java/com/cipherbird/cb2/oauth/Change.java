package com.cipherbird.cb2.oauth;

import java.util.Map;

/** Alters a token before it is made. */
@FunctionalInterface
public interface Change {
    /**
     * Alters the draft in place. Throw to refuse.
     *
     * @param draft the token before it is made
     * @param claims the claims of the old token, empty for a new one
     */
    void change(Draft draft, Map<String, Object> claims);
}
