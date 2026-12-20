package com.cipherbird.cb2.oauth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.DynamicTest.dynamicTest;

import com.cipherbird.cb2.LocalKey;
import com.cipherbird.cb2.PublicKey;
import com.cipherbird.cb2.Rules;
import com.nimbusds.jose.JWSObject;
import com.nimbusds.jose.util.JSONObjectUtils;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;

/** The cases every implementation of docs/OAUTH.md answers the same way. */
class CasesTest {
    private final Map<String, Object> cases = JSONObjectUtils.parse(Files.readString(Path.of("../vectors/cases.json")));
    private final long now = ((Number) cases.get("now")).longValue();
    private final Clock clock = Clock.fixed(Instant.ofEpochSecond(now), ZoneOffset.UTC);
    private final JwtVerifier jwts =
            new JwtVerifier(clock, CasesTest.<Map<String, Object>>list(cases, "issuers").stream().map(CasesTest::issuer).toArray(JwtIssuer[]::new));
    private final Map<String, Object> accessTokens = map(cases, "access_tokens");
    private final AccessTokens local = new AccessTokens("https://me.example",
            AccessKeys.shared(LocalKey.fromPaserk((String) accessTokens.get("local_key"))), clock);
    private final AccessTokens signed = new AccessTokens("https://me.example",
            AccessKeys.checking(PublicKey.fromPaserk((String) accessTokens.get("public_key"))), clock);

    CasesTest() throws Exception {
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(Map<String, Object> from, String name) {
        return (Map<String, Object>) from.getOrDefault(name, Map.of());
    }

    @SuppressWarnings("unchecked")
    private static <T> List<T> list(Map<String, Object> from, String name) {
        return (List<T>) from.getOrDefault(name, List.of());
    }

    private static String[] texts(Map<String, Object> from, String name) {
        return CasesTest.<String>list(from, name).toArray(String[]::new);
    }

    private static JwtIssuer issuer(Map<String, Object> given) {
        String name = (String) given.get("issuer");
        String audience = (String) given.get("audience");
        boolean signIn = "id_token".equals(given.get("accepts"));
        JwtIssuer issuer = signIn ? JwtIssuer.idTokens(name, audience) : JwtIssuer.accessTokens(name, audience);
        if (signIn) {
            issuer.clients(texts(given, "clients")).scopes(texts(given, "scopes"));
        }
        if (given.containsKey("type")) {
            issuer.type((String) given.get("type"));
        }
        return issuer.algorithms(texts(given, "algorithms"))
                .keys(JSONObjectUtils.toJSONString(map(given, "jwks")))
                .subject(claims -> given.get("subject_prefix") + (String) claims.get("sub"));
    }

    private static JwtChecks checks(Map<String, Object> entry) {
        Map<String, Object> given = map(entry, "checks");
        JwtChecks checks = JwtChecks.none().nonce((String) given.get("nonce"));
        if (!given.containsKey("kind")) {
            return checks;
        }
        return "id_token".equals(given.get("kind")) ? checks.idToken() : checks.accessToken();
    }

    private static void refused(String code, Object reason, org.junit.jupiter.api.function.Executable call) {
        OAuthException refusal = assertThrows(OAuthException.class, call);
        assertEquals(code, refusal.code());
        if (reason != null) {
            assertEquals(reason, refusal.reason());
        }
    }

    private Stream<DynamicTest> each(List<Map<String, Object>> entries, java.util.function.Consumer<Map<String, Object>> check) {
        return entries.stream().map(entry -> dynamicTest((String) entry.get("name"), () -> check.accept(entry)));
    }

    @TestFactory
    Stream<DynamicTest> jwts() {
        return each(list(cases, "jwts"), entry -> {
            String token = (String) entry.get("token");
            if (entry.containsKey("refused")) {
                refused("invalid_token", entry.get("refused"), () -> jwts.verify(token, checks(entry)));
                return;
            }
            VerifiedJwt found = jwts.verify(token, checks(entry));
            Map<String, Object> said = Map.of("subject", found.subject(), "client_id", found.clientId(), "scope", found.scope());
            assertEquals(entry.get("accepted"), said);
        });
    }

    @TestFactory
    Stream<DynamicTest> exchanges() {
        Map<String, Service> services = new LinkedHashMap<>();
        map(cases, "services").forEach((name, value) -> {
            Map<String, Object> limits = map(map(cases, "services"), name);
            Number lifetime = (Number) limits.get("lifetime");
            services.put(name, new Service(limits.containsKey("scopes") ? new HashSet<>(list(limits, "scopes")) : null,
                    lifetime == null ? null : lifetime.longValue()));
        });
        Exchange exchange = new Exchange(jwts, local, services, "email");
        return each(list(cases, "exchange"), entry -> {
            String token = CasesTest.<Map<String, Object>>list(cases, "jwts").stream()
                    .filter(jwt -> jwt.get("name").equals(entry.get("jwt"))).map(jwt -> (String) jwt.get("token")).findFirst().orElseThrow();
            String audience = (String) entry.get("audience");
            String asked = (String) entry.get("asked");
            if (entry.containsKey("error")) {
                refused((String) entry.get("error"), null, () -> exchange.exchange(token, audience, asked, JwtChecks.none()));
                return;
            }
            Issued made = exchange.exchange(token, audience, asked, JwtChecks.none());
            assertEquals(((Number) entry.get("expires_in")).longValue(), made.expiresIn());
            assertEquals(entry.get("scope"), made.scope());
            Map<String, Object> claims = local.verify(made.token(), audience);
            assertEquals("user@example.com", claims.get("email"));
            assertEquals(now + made.expiresIn(), Introspection.seconds(claims.get("exp")));
            assertEquals(origin(token), claims.get("origin"));
        });
    }

    private static Map<String, Object> origin(String token) {
        try {
            Map<String, Object> origin = new LinkedHashMap<>(JWSObject.parse(token).getPayload().toJSONObject());
            origin.keySet().retainAll(List.of("iss", "jti"));
            return origin;
        } catch (java.text.ParseException e) {
            throw new IllegalArgumentException(e);
        }
    }

    @TestFactory
    Stream<DynamicTest> accessTokens() {
        return each(list(accessTokens, "tokens"), entry -> {
            String token = (String) entry.get("token");
            AccessTokens tokens = token.startsWith("cb2.public.") ? signed : local;
            if (entry.containsKey("refused")) {
                refused("invalid_token", entry.get("refused"), () -> tokens.verify(token, "orders"));
                assertEquals(Map.of("active", false), Introspection.answer(tokens, token, "orders"));
                return;
            }
            Map<String, Object> claims = tokens.verify(token, "orders", "read", new Rules());
            for (String name : List.of("sub", "client_id", "scope", "exp")) {
                assertEquals(map(entry, "claims").get(name), claims.get(name));
            }
            assertEquals(now + 900, Introspection.answer(tokens, token, "orders").get("exp"));
        });
    }
}
