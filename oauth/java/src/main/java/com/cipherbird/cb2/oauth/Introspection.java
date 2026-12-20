package com.cipherbird.cb2.oauth;

import java.time.OffsetDateTime;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Way 2: what the login server answers to a service that asks about a token (RFC 7662). */
public final class Introspection {
    private static final List<String> AS_THEY_ARE = List.of("iss", "sub", "aud", "jti", "client_id", "scope");

    private Introspection() {
    }

    /**
     * The answer about a token.
     *
     * @param tokens opens it
     * @param token the token
     * @param audience the service that asks, which you have authenticated; a
     *     token for another one is not active to it
     * @return the members of the JSON answer
     * @throws OAuthException when the keys cannot be fetched
     */
    public static Map<String, Object> answer(AccessTokens tokens, String token, String audience) {
        Map<String, Object> claims;
        try {
            claims = tokens.verify(token, audience);
        } catch (OAuthException e) {
            if ("invalid_token".equals(e.code())) {
                return Map.of("active", false);
            }
            throw e;
        }
        Map<String, Object> answer = new LinkedHashMap<>();
        answer.put("active", true);
        answer.put("token_type", "Bearer");
        AS_THEY_ARE.stream().filter(claims::containsKey).forEach(name -> answer.put(name, claims.get(name)));
        answer.put("exp", seconds(claims.get("exp")));
        answer.put("iat", seconds(claims.get("iat")));
        return answer;
    }

    static long seconds(Object time) {
        return OffsetDateTime.parse((String) time).toEpochSecond();
    }
}
