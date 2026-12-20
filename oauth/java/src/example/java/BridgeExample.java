import com.cipherbird.cb2.LocalKey;
import com.cipherbird.cb2.oauth.Bridge;
import com.cipherbird.cb2.oauth.Grant;
import com.cipherbird.cb2.oauth.JwtIssuer;
import com.cipherbird.cb2.oauth.OAuthException;
import com.cipherbird.cb2.oauth.Options;
import com.cipherbird.cb2.oauth.TokenEndpoint;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.util.JSONObjectUtils;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.text.ParseException;
import java.util.List;
import java.util.Map;

/**
 * Tokens in both directions, and changed on the way. Run it in bindings/java
 * with: {@code ./gradlew -q :cb2-oauth:example}
 */
final class BridgeExample {
    private static final String PARTNER = "https://partner.example";

    private BridgeExample() {}

    /**
     * Once, when your server starts. A real provider is one line:
     * {@code Providers.keycloak("https://login.example/realms/main", "my-api")}.
     */
    private static Bridge bridge(LoginProvider provider) {
        return Bridge.builder("https://me.example")
                .key(LocalKey.generate().toPaserk())
                .trust(JwtIssuer.accessTokens("https://login.example", "my-api")
                        .named("login").algorithms("ES256").keys(provider.keys()))
                .services("orders", "billing")
                .partners(LoginProvider.newKey("me-1"), JWSAlgorithm.ES256, PARTNER)
                .build();
    }

    public static void main(String[] args) throws Exception {
        LoginProvider provider = new LoginProvider();
        Bridge bridge = bridge(provider);

        System.out.println("The JWT of a login provider becomes a cb2 token of yours");
        String jwt = provider.signIn("ana");
        String token = bridge.fromJwt(jwt, "orders", new Options().scope("read"));
        sayJwt("in:  JWT", jwt);
        say("out: cb2", bridge.open(token, "orders"));
        System.out.println("  billing opens it: " + refusal(() -> bridge.open(token, "billing")));
        String forged = new LoginProvider().signIn("ana");
        System.out.println("  a forged JWT:     " + refusal(() -> bridge.fromJwt(forged, "orders")));

        System.out.println("\nThe same, changed on the way");
        String changed = bridge.fromJwt(jwt, "orders", new Options().change((draft, old) ->
                draft.subject("user-1").scope(List.of("read", "print")).claim("role", "admin")));
        say("out: cb2", bridge.open(changed, "orders"));

        System.out.println("\nA cb2 token becomes a JWT for a partner, changed on the way");
        sayJwt("out: JWT", bridge.toJwt(changed, PARTNER, new Options().scope("read").change((draft, old) ->
                draft.claim("role", "admin".equals(old.get("role")) ? "buyer" : "guest"))));

        System.out.println("\nA cb2 token becomes one for another service");
        String other = bridge.change(changed, "billing", new Options().scope("read").change((draft, old) ->
                draft.claim("role", "auditor")));
        say("out: cb2", bridge.open(other, "billing"));

        System.out.println("\nYour own login makes a cb2 token");
        String ben = bridge.issue(new Grant("ben", "web", "orders").scope("read"));
        say("out: cb2", bridge.open("Bearer " + ben, "orders"));
        System.out.println("  orders asks about it:  " + active(bridge.introspect(ben, "orders")));
        System.out.println("  billing asks about it: " + active(bridge.introspect(ben, "billing")));

        System.out.println("\nA request to your token endpoint");
        TokenEndpoint.Answer good = bridge.answer(form(jwt, "orders"), null);
        TokenEndpoint.Answer bad = bridge.answer(form(jwt, "payroll"), null);
        Map<String, Object> body = JSONObjectUtils.parse(good.body());
        String made = body.get("access_token").toString().substring(0, 9);
        System.out.println("  for orders:  " + good.status() + ", " + body.get("token_type") + " " + made);
        System.out.println("  for payroll: " + bad.status() + ", " + JSONObjectUtils.parse(bad.body()).get("error"));
    }

    private static String form(String jwt, String audience) {
        return "grant_type=" + text("urn:ietf:params:oauth:grant-type:token-exchange")
                + "&subject_token=" + text(jwt)
                + "&subject_token_type=" + text("urn:ietf:params:oauth:token-type:access_token")
                + "&audience=" + text(audience);
    }

    private static String text(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    /** Shows the claims of a JWT, unchecked. */
    private static void sayJwt(String kind, String jwt) throws ParseException {
        JWTClaimsSet claims = SignedJWT.parse(jwt).getJWTClaimsSet();
        say(kind, claims.toJSONObject());
    }

    private static void say(String kind, Map<String, Object> claims) {
        String role = claims.containsKey("role") ? ", role " + claims.get("role") : "";
        System.out.println("  " + kind + " from " + claims.get("iss") + ": " + claims.get("sub") + ", for "
                + claims.get("aud") + ", may " + claims.get("scope") + role);
    }

    private static String active(Map<String, Object> answer) {
        return Boolean.TRUE.equals(answer.get("active")) ? "active" : "not active";
    }

    private static String refusal(Runnable call) {
        try {
            call.run();
            return "accepted";
        } catch (OAuthException refused) {
            return "refused, " + refused.reason();
        }
    }
}
