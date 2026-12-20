package com.cipherbird.cb2.oauth;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.cipherbird.cb2.LocalKey;
import com.cipherbird.cb2.SecretKey;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

class BridgeTest {
    private static final String ME = "https://me.example";
    private static final String PARTNER = "https://partner.example";
    private static final String TYPE = "urn:ietf:params:oauth:token-type:";

    private final ECKey login = key("login-1");
    private final ECKey mine = key("me-1");

    private static ECKey key(String id) {
        return assertDoesNotThrow(() -> new ECKeyGenerator(Curve.P_256).keyID(id).algorithm(JWSAlgorithm.ES256).generate());
    }

    private String jwt() throws Exception {
        SignedJWT jwt = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.ES256).type(new JOSEObjectType("at+jwt")).keyID("login-1").build(),
                new JWTClaimsSet.Builder().issuer("https://login.example").audience("my-api").subject("ana")
                        .claim("client_id", "web").claim("scope", "read write")
                        .expirationTime(Date.from(Instant.now().plusSeconds(600))).build());
        jwt.sign(new ECDSASigner(login));
        return jwt.serialize();
    }

    private Bridge.Builder builder() {
        JwtIssuer provider = JwtIssuer.accessTokens("https://login.example", "my-api").named("login").algorithms("ES256")
                .keys(new JWKSet(login.toPublicJWK()).toString());
        return Bridge.builder(ME).key(LocalKey.generate().toPaserk()).trust(provider).services("orders", "billing")
                .partners(mine, JWSAlgorithm.ES256, PARTNER);
    }

    private static Map<String, Object> read(Bridge own, String token) throws Exception {
        SignedJWT jwt = SignedJWT.parse(token);
        ECKey key = JWKSet.parse(own.jwks()).getKeyByKeyId("me-1").toECKey();
        assertFalse(key.isPrivate());
        assertTrue(jwt.verify(new ECDSAVerifier(key)));
        assertEquals(List.of(PARTNER), jwt.getJWTClaimsSet().getAudience());
        return jwt.getJWTClaimsSet().getClaims();
    }

    private static long left(Map<String, Object> claims) {
        return Introspection.seconds(claims.get("exp")) - Instant.now().getEpochSecond();
    }

    private static void refused(String reason, int status, Executable call) {
        OAuthException refusal = assertThrows(OAuthException.class, call);
        assertEquals(reason + " " + status, refusal.reason() + " " + refusal.status());
    }

    @Test
    void thereAndBack() throws Exception {
        Bridge own = builder().build();
        String token = own.fromJwt("Bearer " + jwt(), "orders", new Options().scope("read"));
        Map<String, Object> claims = own.open("bearer " + token, "orders", new Options().scope("read"));
        assertEquals(List.of("login|ana", "read", "web"), List.of(claims.get("sub"), claims.get("scope"), claims.get("client_id")));
        Map<String, Object> out = read(own, own.toJwt(token, PARTNER));
        assertEquals(List.of("login|ana", "read"), List.of(out.get("sub"), out.get("scope")));
    }

    @Test
    void aFunctionChangesATokenInEitherDirection() throws Exception {
        List<String> seen = new ArrayList<>();
        Bridge own = builder().change((draft, old) -> {
            seen.add(draft.isJwt() + " " + old.get("sub"));
            draft.claim("tenant", "acme");
        }).build();
        String token = own.fromJwt(jwt(), "orders", new Options().change((draft, old) ->
                draft.subject("user-1").scope(List.of("read", "print")).lifetime(60L).claim("role", "admin")));
        Map<String, Object> claims = own.open(token, "orders", new Options().scope("read print"));
        assertEquals(List.of("user-1", "acme", "admin"), List.of(claims.get("sub"), claims.get("tenant"), claims.get("role")));
        assertTrue(left(claims) <= 60);
        String jwt = own.toJwt(token, PARTNER, new Options().change((draft, old) -> draft.claim("role", old.get("role"))));
        Map<String, Object> out = read(own, jwt);
        assertEquals(List.of("acme", "admin"), List.of(out.get("tenant"), out.get("role")));
        assertEquals(List.of("false ana", "true user-1"), seen);
    }

    @Test
    void aCb2TokenBecomesAnotherAndNeverLivesLonger() {
        Bridge own = builder().build();
        String token = own.issue(new Grant("ben", "web", "orders").scope("read write").lifetime(100).claim("role", "ops"));
        String other = own.change(token, "billing", new Options().scope("read")
                .change((draft, old) -> draft.lifetime(9_999L).claim("reason", "refund").claim("role", null)));
        Map<String, Object> claims = own.open(other, "billing");
        assertEquals(List.of("ben", "read", "refund"), List.of(claims.get("sub"), claims.get("scope"), claims.get("reason")));
        assertNull(claims.get("role"));
        assertTrue(left(claims) <= 100);
        String tied = own.issue(new Grant("ben", "web", "orders").cnf(LocalKey.generate().toPaserk()));
        refused("missing_proof", 401, () -> own.change(tied, "orders", new Options()));
    }

    @Test
    void whatAChangeCannotDo() throws Exception {
        Bridge own = builder().build();
        String jwt = jwt();
        for (String name : List.of("iss", "aud", "exp", "sub", "cnf")) {
            Options puts = new Options().change((draft, old) -> draft.claim(name, "x"));
            assertThrows(IllegalArgumentException.class, () -> own.fromJwt(jwt, "orders", puts));
        }
        String token = own.fromJwt(jwt, "orders", new Options().change((draft, old) -> draft.lifetime(999_999L)));
        assertTrue(left(own.open(token, "orders")) <= 600);
        assertThrows(IllegalArgumentException.class,
                () -> own.toJwt(token, PARTNER, new Options().change((draft, old) -> draft.subject(""))));
        assertThrows(UnsupportedOperationException.class,
                () -> own.toJwt(token, PARTNER, new Options().change((draft, old) -> old.put("sub", "x"))));
    }

    @Test
    void refusalsHaveAStatusToAnswerWith() {
        Bridge own = builder().build();
        String token = own.issue(new Grant("ben", "web", "orders").scope("read"));
        refused("audience_mismatch", 401, () -> own.open(token, "billing"));
        refused("scope", 403, () -> own.open(token, "orders", new Options().scope("write")));
        refused("invalid", 401, () -> own.open(null, "orders"));
        refused("audience", 400, () -> own.toJwt(token, "https://stranger.example"));
        refused("audience", 400, () -> own.issue(new Grant("ben", "web", "payroll")));
    }

    @Test
    void theTokenEndpointGoesBothWays() throws Exception {
        Bridge own = builder().change((draft, old) -> draft.claim("via", "endpoint")).build();
        Map<String, Object> first = Json.parse(own.answer(form(jwt(), "orders"), null).body());
        String made = (String) first.get("access_token");
        assertEquals("endpoint", own.open(made, "orders").get("via"));
        assertEquals(200, own.answer(form(made, PARTNER) + "&requested_token_type=" + text(TYPE + "jwt"), null).status());
        assertEquals("login|ana", own.introspect(made, "orders").get("sub"));
        assertEquals(Map.of("active", false), own.introspect(made, "billing"));
    }

    private static String form(String token, String audience) {
        return "grant_type=" + text("urn:ietf:params:oauth:grant-type:token-exchange") + "&subject_token=" + text(token)
                + "&subject_token_type=" + text(TYPE + "access_token") + "&audience=" + text(audience);
    }

    private static String text(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    @Test
    void keysChangeAndPairsPublishTheirHalves() throws Exception {
        String old = SecretKey.generate().toPaserk();
        String recent = SecretKey.generate().toPaserk();
        String token = builder().key(old).build().issue(new Grant("ben", "web", "orders"));
        Bridge own = builder().key(recent, old).build();
        assertEquals("ben", own.open(token, "orders").get("sub"));
        assertEquals(2, Json.list(Json.parse(own.publicKeys()).get("keys")).size());
        for (Bridge.Builder wrong : List.of(builder().key("secret"), builder().key(), builder().services(),
                builder().key(LocalKey.generate().toPaserk(), old), builder().partners(mine, JWSAlgorithm.ES256))) {
            assertThrows(IllegalArgumentException.class, wrong::build);
        }
    }

    @Test
    void theProvidersHaveTheSettingsOfTheDocument() {
        String tenant = "3b2c1d4e-0000-4000-8000-000000000000";
        JwtIssuer[] all = {Providers.google("client", "read"), Providers.auth0("https://me.eu.auth0.com/", "api"),
            Providers.entra(tenant, "api"), Providers.keycloak("https://login.example/realms/main/", "api")};
        assertEquals(List.of("https://accounts.google.com", "https://me.eu.auth0.com/",
                "https://login.microsoftonline.com/" + tenant + "/v2.0", "https://login.example/realms/main"),
                List.of(all[0].name, all[1].name, all[2].name, all[3].name));
        assertDoesNotThrow(() -> new JwtVerifier(all));
        JwtIssuer second = Providers.keycloak("https://b.example/realms/x", "api");
        assertThrows(IllegalArgumentException.class, () -> new JwtVerifier(all[3], second));
        assertDoesNotThrow(() -> new JwtVerifier(all[3], second.named("staff")));
    }
}
