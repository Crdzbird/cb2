package com.cipherbird.cb2.oauth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.cipherbird.cb2.LocalKey;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;

/** Real tokens of a Keycloak server; oauth/keycloak/run.sh starts it and sets the two variables. */
@EnabledIfEnvironmentVariable(named = "TOKENS", matches = ".+")
class KeycloakTest {
    private static final String ISSUER = System.getenv("ISSUER");
    private final AccessTokens tokens = new AccessTokens("https://me.example", AccessKeys.shared(LocalKey.generate()));

    private Exchange exchange(String type) {
        JwtIssuer issuer = JwtIssuer.accessTokens(ISSUER, "my-api").algorithms("RS256").type(type)
                .keysAt(URI.create(ISSUER + "/protocol/openid-connect/certs"));
        return new Exchange(new JwtVerifier(issuer), tokens, Service.named("orders"), "preferred_username");
    }

    @Test
    void accessTokensAreExchangedAndIdTokensRefused() throws Exception {
        Map<String, Object> from = Json.parse(Files.readString(Path.of(System.getenv("TOKENS"))));
        Map.of("JWT", "web", "at+jwt", "rfc9068").forEach((type, client) -> {
            Issued made = exchange(type).exchange(token(from, client, "access_token"), "orders");
            Map<String, Object> claims = tokens.verify(made.token(), "orders");
            assertEquals("ana", claims.get("preferred_username"));
            assertThrows(OAuthException.class, () -> exchange(type).exchange(token(from, client, "id_token"), "orders"));
        });
        OAuthException refusal = assertThrows(OAuthException.class,
                () -> exchange("JWT").exchange(token(from, "no_audience", "access_token"), "orders"));
        assertEquals("audience", refusal.reason());
    }

    private static String token(Map<String, Object> from, String client, String kind) {
        return (String) ((Map<?, ?>) from.get(client)).get(kind);
    }
}
