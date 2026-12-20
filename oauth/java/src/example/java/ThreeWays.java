import com.cipherbird.cb2.LocalKey;
import com.cipherbird.cb2.Rules;
import com.cipherbird.cb2.oauth.AccessKeys;
import com.cipherbird.cb2.oauth.AccessTokens;
import com.cipherbird.cb2.oauth.Exchange;
import com.cipherbird.cb2.oauth.Grant;
import com.cipherbird.cb2.oauth.HandOut;
import com.cipherbird.cb2.oauth.Introspection;
import com.cipherbird.cb2.oauth.Issued;
import com.cipherbird.cb2.oauth.JwtChecks;
import com.cipherbird.cb2.oauth.JwtIssuer;
import com.cipherbird.cb2.oauth.JwtVerifier;
import com.cipherbird.cb2.oauth.OAuthException;
import com.cipherbird.cb2.oauth.Service;
import com.cipherbird.cb2.oauth.Signing;
import com.cipherbird.cb2.oauth.TokenEndpoint;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.util.JSONObjectUtils;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

/**
 * The three ways of cb2-oauth, one after the other. Run it in bindings/java
 * with: {@code ./gradlew -q :cb2-oauth:threeWays}
 */
final class ThreeWays {
    private ThreeWays() {}

    public static void main(String[] args) throws Exception {
        LoginProvider provider = new LoginProvider();

        System.out.println("Way 1: the JWT of a login provider becomes a cb2 token of yours");
        AccessTokens tokens = new AccessTokens("https://me.example", AccessKeys.shared(LocalKey.generate()));
        JwtIssuer login = JwtIssuer.accessTokens("https://login.example", "my-api")
                .algorithms("ES256")
                .keys(provider.keys());
        Exchange exchange = new Exchange(new JwtVerifier(login), tokens, Service.named("orders", "billing"));

        String jwt = provider.signIn("ana");
        Issued ana = exchange.exchange(jwt, "orders", "read", JwtChecks.none());
        Map<String, Object> opened = tokens.verify(ana.token(), "orders");
        System.out.println("  in:  " + say(jwt));
        System.out.println("  out: " + say("cb2", opened, opened.get("aud")));
        System.out.println("  orders opens it:  welcome " + opened.get("sub"));
        System.out.println("  billing opens it: " + refusal(() -> tokens.verify(ana.token(), "billing")));
        String forged = new LoginProvider().signIn("ana");
        System.out.println("  a forged JWT:     " + refusal(() -> exchange.exchange(forged, "orders")));

        System.out.println("\nWay 2: your own login server issues cb2");
        Issued ben = tokens.issue(new Grant("ben", "web", "orders").scope("read"));
        Map<String, Object> issued = tokens.verify(ben.token(), "orders");
        System.out.println("  out: " + say("cb2", issued, issued.get("aud")));
        System.out.println("  orders asks about it:  " + active(Introspection.answer(tokens, ben.token(), "orders")));
        System.out.println("  billing asks about it: " + active(Introspection.answer(tokens, ben.token(), "billing")));

        System.out.println("\nWay 3: a cb2 token becomes a JWT for an outside service");
        Signing signing = new Signing("https://me.example", LoginProvider.newKey("me-1"), JWSAlgorithm.ES256);
        HandOut handOut = new HandOut(tokens, List.of("orders"), signing, Service.named("https://partner.example"));
        Issued out = handOut.exchange(ana.token(), "https://partner.example", null, new Rules());
        System.out.println("  in:  " + say("cb2", opened, opened.get("aud")));
        System.out.println("  out: " + say(out.token()));

        System.out.println("\nWay 1 as a request to a token endpoint");
        TokenEndpoint endpoint = new TokenEndpoint(exchange, null);
        TokenEndpoint.Answer good = endpoint.answer(form(jwt, "orders"), null);
        TokenEndpoint.Answer bad = endpoint.answer(form(jwt, "payroll"), null);
        Map<String, Object> body = JSONObjectUtils.parse(good.body());
        String token = body.get("access_token").toString().substring(0, 9);
        System.out.println("  for orders:  " + good.status() + ", " + body.get("token_type") + " " + token);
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
    private static String say(String jwt) throws java.text.ParseException {
        JWTClaimsSet claims = SignedJWT.parse(jwt).getJWTClaimsSet();
        return say("JWT", claims.getClaims(), claims.getAudience().get(0));
    }

    private static String say(String kind, Map<String, Object> claims, Object audience) {
        return kind + " from " + claims.get("iss") + ": " + claims.get("sub") + ", for " + audience
                + ", may " + claims.get("scope");
    }

    private static String active(Map<String, Object> answer) {
        return Boolean.TRUE.equals(answer.get("active"))
                ? "active, " + answer.get("sub") + " may " + answer.get("scope")
                : "not active";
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
