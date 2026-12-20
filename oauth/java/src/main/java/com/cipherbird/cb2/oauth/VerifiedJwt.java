package com.cipherbird.cb2.oauth;

import java.util.List;
import java.util.Map;

/**
 * What a JWT that passed every check says.
 *
 * @param claims all its claims
 * @param issuer the provider
 * @param subject the user, as your mapping names them
 * @param clientId the client it was given to
 * @param scope its scopes, or those a user who signed in gets
 */
public record VerifiedJwt(
        Map<String, Object> claims, String issuer, String subject, String clientId, List<String> scope) {
}
