package com.cipherbird.cb2.oauth;

/**
 * A new token.
 *
 * @param token the token
 * @param expiresIn the seconds it lives
 * @param scope its scope, names separated by one space; empty when it has none
 */
public record Issued(String token, long expiresIn, String scope) {
}
