package com.cipherbird.cb2.oauth;

import com.cipherbird.cb2.Rules;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;

/** Ways 1 and 3 at a token endpoint (RFC 8693). You authenticate the client before. */
public final class TokenEndpoint {
    private static final String GRANT = "urn:ietf:params:oauth:grant-type:token-exchange";
    private static final String TYPE = "urn:ietf:params:oauth:token-type:";
    private static final String ACCESS = TYPE + "access_token";
    private static final String JWT = TYPE + "jwt";
    private static final String ID = TYPE + "id_token";
    private static final int OK = 200;
    private static final int BAD = 400;
    private static final int UNAVAILABLE = 503;

    private final Exchange exchange;
    private final HandOut handOut;

    /**
     * An answer.
     *
     * @param status the HTTP status
     * @param body the JSON text
     * @param refusal the refusal for your log, or null
     */
    public record Answer(int status, String body, OAuthException refusal) {
    }

    /**
     * An endpoint. With both, requested_token_type chooses.
     *
     * @param exchange way 1, or null
     * @param handOut way 3, or null
     */
    public TokenEndpoint(Exchange exchange, HandOut handOut) {
        this.exchange = exchange;
        this.handOut = handOut;
    }

    /**
     * Answers a request.
     *
     * @param form the body of the request, application/x-www-form-urlencoded
     * @param nonce the nonce of the login an ID token is from, or null
     * @return the answer
     */
    public Answer answer(String form, String nonce) {
        try {
            Map<String, String> values = parameters(form);
            String asked = values.getOrDefault("requested_token_type", ACCESS);
            Issued made = swap(values, asked, nonce);
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("access_token", made.token());
            body.put("issued_token_type", asked);
            body.put("token_type", "Bearer");
            body.put("expires_in", made.expiresIn());
            if (!made.scope().isEmpty()) {
                body.put("scope", made.scope());
            }
            return new Answer(OK, Json.write(body), null);
        } catch (OAuthException e) {
            String code = "invalid_token".equals(e.code()) ? "invalid_grant" : e.code();
            int status = "temporarily_unavailable".equals(code) ? UNAVAILABLE : BAD;
            return new Answer(status, Json.write(Map.of("error", code)), e);
        }
    }

    private Issued swap(Map<String, String> values, String asked, String nonce) {
        String given = values.getOrDefault("subject_token_type", "");
        String token = values.get("subject_token");
        String audience = values.getOrDefault("audience", values.get("resource"));
        String scope = values.get("scope");
        if (asked.equals(JWT) && given.equals(ACCESS) && handOut != null) {
            return handOut.exchange(token, audience, scope, new Rules());
        }
        if (asked.equals(ACCESS) && exchange != null) {
            JwtChecks checks = JwtChecks.none().nonce(nonce);
            return exchange.exchange(token, audience, scope, switch (given) {
                case ACCESS -> checks.accessToken();
                case ID -> checks.idToken();
                case JWT -> checks;
                default -> throw OAuthException.request("token_type");
            });
        }
        throw OAuthException.request("token_type");
    }

    private static Map<String, String> parameters(String form) {
        Map<String, String> values = new HashMap<>();
        try {
            for (String pair : form.split("&")) {
                String[] parts = pair.split("=", 2);
                String name = URLDecoder.decode(parts[0], StandardCharsets.UTF_8);
                String value = parts.length == 1 ? "" : URLDecoder.decode(parts[1], StandardCharsets.UTF_8);
                if (values.put(name, value) != null) {
                    throw OAuthException.request("parameters");
                }
            }
        } catch (IllegalArgumentException e) {
            throw OAuthException.request("parameters");
        }
        boolean wrong = values.containsKey("actor_token") || (values.containsKey("audience") && values.containsKey("resource"));
        if (wrong || !GRANT.equals(values.get("grant_type")) || values.getOrDefault("subject_token", "").isEmpty()) {
            throw OAuthException.request("parameters");
        }
        return values;
    }
}
