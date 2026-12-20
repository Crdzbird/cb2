package com.cipherbird.cb2.oauth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.cipherbird.cb2.LocalKey;
import com.cipherbird.cb2.Rules;
import com.cipherbird.cb2.SecretKey;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSObject;
import com.nimbusds.jose.Payload;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.OctetSequenceKey;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.OctetSequenceKeyGenerator;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Collectors;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

class WaysTest {
    private static final String ISSUER = "https://login.example";
    private static final String ME = "https://me.example";
    private static final String PARTNER = "https://partner.example";
    private static final String TYPE = "urn:ietf:params:oauth:token-type:";

    private final RSAKey key = new RSAKeyGenerator(2048).keyID("1").algorithm(JWSAlgorithm.RS256).generate();
    private final String keySet = new JWKSet(key.toPublicJWK()).toString();
    private final AtomicInteger hits = new AtomicInteger();
    private volatile int status = 200;
    private volatile String cb2Keys = "{}";
    private HttpServer server;

    WaysTest() throws Exception {
    }

    @BeforeEach
    void serve() throws IOException {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/", request -> {
            hits.incrementAndGet();
            byte[] body = (request.getRequestURI().getPath().equals("/jwks") ? keySet : cb2Keys).getBytes(StandardCharsets.UTF_8);
            request.getResponseHeaders().add("Location", "/jwks");
            request.sendResponseHeaders(status, body.length);
            request.getResponseBody().write(body);
            request.close();
        });
        server.start();
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    private URI at(String path) {
        return URI.create("http://127.0.0.1:" + server.getAddress().getPort() + path);
    }

    private String jwt(String keyId, Map<String, Object> change) throws Exception {
        Map<String, Object> claims = new HashMap<>(Map.of("iss", ISSUER, "aud", "me", "sub", "user-1", "client_id", "web",
                "scope", "read write", "exp", Instant.now().getEpochSecond() + 600));
        claims.putAll(change);
        JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.RS256).type(new JOSEObjectType("at+jwt")).keyID(keyId).build();
        JWSObject jws = new JWSObject(header, new Payload(claims));
        jws.sign(new RSASSASigner(key));
        return jws.serialize();
    }

    private static JwtIssuer issuer() {
        return JwtIssuer.accessTokens(ISSUER, "me").algorithms("RS256");
    }

    private static AccessTokens own() {
        return new AccessTokens(ME, AccessKeys.shared(LocalKey.generate()));
    }

    private static void refused(String code, String reason, Executable call) {
        OAuthException refusal = assertThrows(OAuthException.class, call);
        assertEquals(code + ": " + reason, refusal.getMessage());
    }

    @Test
    void madeUpKeyNamesDoNotFetchTheListAgain() throws Exception {
        JwtVerifier jwts = new JwtVerifier(issuer().keysAt(at("/jwks")));
        assertEquals("user-1", jwts.verify(jwt("1", Map.of()), JwtChecks.none()).subject());
        for (int i = 0; i < 5; i++) {
            String token = jwt("made-up-" + i, Map.of());
            refused("invalid_token", "signature", () -> jwts.verify(token, JwtChecks.none()));
        }
        assertEquals(1, hits.get());
    }

    @Test
    void aProviderThatIsDownIsNoFaultOfTheToken() throws Exception {
        String token = jwt("1", Map.of());
        for (int bad : new int[] {500, 302}) {
            status = bad;
            JwtVerifier jwts = new JwtVerifier(issuer().keysAt(at("/jwks")));
            refused("temporarily_unavailable", "keys", () -> jwts.verify(token, JwtChecks.none()));
        }
    }

    @Test
    void whatIsUnsafeIsRefusedAtTheStart() throws Exception {
        for (String algorithm : List.of("HS256", "none", "RS1")) {
            assertThrows(IllegalArgumentException.class, () -> issuer().algorithms(algorithm));
        }
        assertThrows(IllegalArgumentException.class, () -> JwtIssuer.accessTokens(ISSUER, ""));
        assertThrows(IllegalArgumentException.class, () -> issuer().keysAt(URI.create("http://login.example/jwks")));
        assertThrows(IllegalArgumentException.class, () -> issuer().keysAt(URI.create("file:///etc/passwd")));
        assertThrows(IllegalArgumentException.class, () -> new JwtVerifier(issuer()));
        assertThrows(IllegalArgumentException.class, () -> new JwtVerifier(JwtIssuer.accessTokens(ISSUER, "me").keys(keySet)));
        assertThrows(IllegalStateException.class, () -> issuer().scopes("admin"));
        JwtIssuer other = JwtIssuer.accessTokens("https://other.example", "me").algorithms("RS256").keys(keySet);
        assertThrows(IllegalArgumentException.class, () -> new JwtVerifier(issuer().keys(keySet), other));
        OctetSequenceKey secret = new OctetSequenceKeyGenerator(256).keyID("1").generate();
        assertThrows(IllegalArgumentException.class, () -> new Signing(ME, secret, JWSAlgorithm.HS256));
        assertThrows(IllegalArgumentException.class, () -> new Signing(ME, key.toPublicJWK(), JWSAlgorithm.RS256));
    }

    @Test
    void aTokenTiedToAClientNeedsTheWordOfTheCaller() throws Exception {
        Exchange exchange = new Exchange(new JwtVerifier(issuer().keys(keySet)), own(), Service.named("orders"));
        String tied = jwt("1", Map.of("cnf", Map.of("jkt", "x")));
        refused("invalid_token", "sender_constrained", () -> exchange.exchange(tied, "orders"));
        assertFalse(exchange.exchange(tied, "orders", null, JwtChecks.none().proofChecked()).token().isEmpty());
    }

    @Test
    void servicesFollowAChangeOfKeys() {
        AtomicLong nanos = new AtomicLong();
        try (SecretKey first = SecretKey.generate(); SecretKey second = SecretKey.generate()) {
            cb2Keys = AccessKeys.publish(first);
            AccessTokens service = new AccessTokens(ME, AccessKeys.at(at("/keys"), nanos::get));
            String old = new AccessTokens(ME, AccessKeys.signing(first)).issue(new Grant("u", "web", "orders")).token();
            String fresh = new AccessTokens(ME, AccessKeys.signing(second, first)).issue(new Grant("u", "web", "orders")).token();
            assertEquals("u", service.verify(old, "orders").get("sub"));
            refused("invalid_token", "invalid", () -> service.verify(fresh, "orders"));
            assertEquals(1, hits.get());
            cb2Keys = AccessKeys.publish(second, first);
            nanos.set(31_000_000_000L);
            assertEquals("u", service.verify(fresh, "orders").get("sub"));
            assertEquals("u", service.verify(old, "orders").get("sub"));
            assertThrows(IllegalStateException.class, () -> service.issue(new Grant("u", "web", "orders")));
        }
    }

    @Test
    void handOut() throws Exception {
        AccessTokens tokens = own();
        HandOut way = new HandOut(tokens, List.of("orders"), new Signing(ME, key, JWSAlgorithm.RS256),
                Map.of(PARTNER, new Service(Set.of("read"), null)));
        String old = tokens.issue(new Grant("u", "web", "orders").scope("read write").lifetime(100)).token();
        Issued made = way.exchange(old, PARTNER, null, new Rules());
        JWSObject jws = JWSObject.parse(made.token());
        assertTrue(jws.verify(new RSASSAVerifier(key.toPublicJWK())));
        assertEquals("at+jwt", jws.getHeader().getType().getType());
        Map<String, Object> claims = jws.getPayload().toJSONObject();
        assertEquals(List.of(ME, "u", PARTNER, "web", "read"),
                List.of(claims.get("iss"), claims.get("sub"), claims.get("aud"), claims.get("client_id"), claims.get("scope")));
        assertTrue(((Number) claims.get("exp")).longValue() <= Instant.now().getEpochSecond() + 100);
        String elsewhere = tokens.issue(new Grant("u", "web", "billing")).token();
        refused("invalid_token", "audience_mismatch", () -> way.exchange(elsewhere, PARTNER, null, new Rules()));
    }

    @Test
    void tokenEndpoint() throws Exception {
        AccessTokens tokens = own();
        Exchange exchange = new Exchange(new JwtVerifier(issuer().keys(keySet)), tokens, Service.named("orders"));
        HandOut handOut = new HandOut(tokens, List.of("orders"), new Signing(ME, key, JWSAlgorithm.RS256), Service.named(PARTNER));
        TokenEndpoint endpoint = new TokenEndpoint(exchange, handOut);
        Map<String, String> form = Map.of("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange", "subject_token",
                jwt("1", Map.of()), "subject_token_type", TYPE + "jwt", "audience", "orders", "scope", "read");
        TokenEndpoint.Answer answer = endpoint.answer(form(form, Map.of()), null);
        assertEquals(200, answer.status());
        String cb2 = (String) Json.claims(answer.body()).get("access_token");
        TokenEndpoint.Answer out = endpoint.answer(form(form, Map.of("subject_token", cb2, "subject_token_type", TYPE + "access_token",
                "requested_token_type", TYPE + "jwt", "audience", PARTNER)), null);
        assertTrue(((String) Json.claims(out.body()).get("access_token")).startsWith("eyJ"));
        Map<Map<String, String>, String> wrong = Map.of(
                Map.of("subject_token", "nonsense"), "invalid_grant",
                Map.of("subject_token_type", TYPE + "id_token"), "invalid_grant",
                Map.of("audience", "billing"), "invalid_target",
                Map.of("scope", "admin"), "invalid_scope",
                Map.of("grant_type", "password"), "invalid_request",
                Map.of("actor_token", "x"), "invalid_request",
                Map.of("resource", "orders"), "invalid_request",
                Map.of("requested_token_type", TYPE + "refresh_token"), "invalid_request");
        wrong.forEach((change, error) -> assertEquals(error(error), endpoint.answer(form(form, change), null).body()));
        assertEquals(error("invalid_request"), endpoint.answer(form(form, Map.of()) + "&scope=admin", null).body());
        assertEquals(error("invalid_request"), endpoint.answer("%", null).body());
        assertEquals(error("invalid_request"), new TokenEndpoint(null, handOut).answer(form(form, Map.of()), null).body());
    }

    private static String error(String code) {
        return Json.write(Map.of("error", code));
    }

    private static String form(Map<String, String> values, Map<String, String> change) {
        Map<String, String> all = new HashMap<>(values);
        all.putAll(change);
        return all.entrySet().stream()
                .map(e -> e.getKey() + "=" + URLEncoder.encode(e.getValue(), StandardCharsets.UTF_8)).collect(Collectors.joining("&"));
    }

    @Test
    void claimsAndRulesOfYourOwnCannotReplaceThoseOfTheToken() {
        assertThrows(IllegalArgumentException.class, () -> new Grant("u", "web", "orders").claim("sub", "admin"));
        AccessTokens tokens = own();
        String token = tokens.issue(new Grant("u", "web", "billing").scope("read")).token();
        Rules loose = new Rules().allowAnyAudience(true).allowAnyIssuer(true);
        refused("invalid_token", "audience_mismatch", () -> tokens.verify(token, "orders", null, loose));
        refused("insufficient_scope", "scope", () -> tokens.verify(token, "billing", "write", new Rules()));
    }
}
