package com.cipherbird.cb2.oauth;

import com.nimbusds.jose.util.Base64URL;
import java.text.ParseException;
import java.time.Clock;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * Checks the tokens of login providers, which are JWTs, in the order
 * docs/OAUTH.md gives. Safe to share between threads.
 */
public final class JwtVerifier {
    private static final int MAX_LENGTH = 16384;
    private static final int PARTS = 3;
    private static final List<String> ID_TOKEN_CLAIMS = List.of("nonce", "at_hash", "c_hash", "s_hash");
    private static final List<String> CLIENT_CLAIMS = List.of("client_id", "azp", "appid", "cid");

    private record Jwt(Map<String, Object> header, Map<String, Object> claims) {
    }

    private final Map<String, JwtIssuer> issuers = new HashMap<>();
    private final Clock clock;

    /**
     * A verifier for the providers you name.
     *
     * @param issuers the providers; with more than one each needs a name of its own or a subject
     */
    public JwtVerifier(JwtIssuer... issuers) {
        this(Clock.systemUTC(), issuers);
    }

    /**
     * A verifier with a clock of your own.
     *
     * @param clock the clock
     * @param issuers the providers; with more than one each needs a name of its own or a subject
     */
    public JwtVerifier(Clock clock, JwtIssuer... issuers) {
        this.clock = clock;
        Set<String> names = new HashSet<>();
        for (JwtIssuer issuer : issuers) {
            if (issuer.algorithms.isEmpty() || issuer.keys == null) {
                throw new IllegalArgumentException(issuer.name + " needs algorithms and keys");
            }
            boolean sure = issuer.prefix == null ? issuer.subject != null || issuers.length == 1 : names.add(issuer.prefix);
            if (!sure) {
                throw new IllegalArgumentException("with more than one issuer each needs a name of its own or subject, "
                        + "so that no user of one is taken for a user of another");
            }
            this.issuers.put(issuer.name, issuer);
        }
        if (issuers.length == 0 || this.issuers.size() != issuers.length) {
            throw new IllegalArgumentException("name each issuer once");
        }
    }

    /**
     * Checks a JWT.
     *
     * @param token the JWT
     * @param checks what you know about it
     * @return what it says
     * @throws OAuthException when it is refused, or the keys cannot be fetched
     */
    public VerifiedJwt verify(String token, JwtChecks checks) {
        if (token != null && token.length() > MAX_LENGTH) {
            throw OAuthException.token("too_large");
        }
        Jwt jwt = unverified(token);
        JwtIssuer issuer = issuers.get(String.valueOf(jwt.claims.get("iss")));
        if (issuer == null) {
            throw OAuthException.token("unknown_issuer");
        }
        requireSignature(token, jwt.header, issuer, checks);
        requireTimes(jwt.claims);
        if (!Json.list(jwt.claims.get("aud")).contains(issuer.audience)) {
            throw OAuthException.token("audience");
        }
        String client = issuer.signIn ? idTokenClient(jwt.claims, issuer, checks) : accessTokenClient(jwt.claims, issuer, checks);
        String subject = issuer.subjectOf(jwt.claims);
        List<String> scope = issuer.signIn ? issuer.scopes.apply(jwt.claims) : scope(jwt.claims);
        return new VerifiedJwt(jwt.claims, issuer.name, subject, client, scope);
    }

    /** Header and claims, read before the signature is checked only to find out whose key to use. */
    private static Jwt unverified(String token) {
        String[] parts = token == null ? new String[0] : token.split("\\.", -1);
        if (parts.length != PARTS) {
            throw OAuthException.token("malformed");
        }
        try {
            Jwt jwt = new Jwt(decode(parts[0]), decode(parts[1]));
            if (!jwt.header.containsKey("crit")) {
                return jwt;
            }
        } catch (ParseException e) {
            throw OAuthException.token("malformed", e);
        }
        throw OAuthException.token("malformed");
    }

    private static Map<String, Object> decode(String part) throws ParseException {
        return Json.parse(new Base64URL(part).decodeToString());
    }

    /** application/at+jwt and at+jwt are the same type. */
    static String typeName(Object typ) {
        String name = typ instanceof String text ? text.toLowerCase(Locale.ROOT) : "";
        return name.startsWith("application/") ? name.substring("application/".length()) : name;
    }

    private static void requireSignature(String token, Map<String, Object> header, JwtIssuer issuer, JwtChecks checks) {
        if (!(header.get("alg") instanceof String algorithm) || !issuer.algorithms.contains(algorithm)) {
            throw OAuthException.token("algorithm");
        }
        if (!typeName(header.get("typ")).equals(issuer.type) || (checks.signIn != null && checks.signIn != issuer.signIn)) {
            throw OAuthException.token("type");
        }
        JwtKey key = header.get("kid") instanceof String id ? issuer.keys.apply(id) : null;
        if (key == null || !key.signed(token)) {
            throw OAuthException.token("signature");
        }
    }

    private void requireTimes(Map<String, Object> claims) {
        long now = clock.instant().getEpochSecond();
        Object exp = claims.get("exp");
        if (!Json.isTime(exp) || ((Number) exp).doubleValue() <= now) {
            throw OAuthException.token("expired");
        }
        Object nbf = claims.get("nbf");
        if (claims.containsKey("nbf") && (!Json.isTime(nbf) || ((Number) nbf).doubleValue() > now)) {
            throw OAuthException.token("not_yet_valid");
        }
    }

    private static String accessTokenClient(Map<String, Object> claims, JwtIssuer issuer, JwtChecks checks) {
        boolean marked = "ID".equals(claims.get("typ")) || ID_TOKEN_CLAIMS.stream().anyMatch(claims::containsKey);
        if (marked && !issuer.type.equals(JwtIssuer.ACCESS_TOKEN)) {
            throw OAuthException.token("id_token");
        }
        Object client = CLIENT_CLAIMS.stream().map(claims::get).filter(Json::isText).findFirst().orElse(null);
        if (client == null || !Json.isText(claims.get("sub"))) {
            throw OAuthException.token("missing_claim");
        }
        if (claims.containsKey("cnf") && !checks.proofChecked) {
            throw OAuthException.token("sender_constrained");
        }
        return (String) client;
    }

    private static String idTokenClient(Map<String, Object> claims, JwtIssuer issuer, JwtChecks checks) {
        Object azp = claims.get("azp");
        if (claims.containsKey("azp") ? !issuer.clients.contains(azp) : Json.list(claims.get("aud")).size() > 1) {
            throw OAuthException.token("client");
        }
        if (claims.containsKey("scope") || claims.containsKey("scp") || "Bearer".equals(claims.get("typ"))) {
            throw OAuthException.token("access_token");
        }
        if (!Objects.equals(claims.get("nonce"), checks.nonce)) {
            throw OAuthException.token("nonce");
        }
        if (!Json.isText(claims.get("sub"))) {
            throw OAuthException.token("missing_claim");
        }
        if (claims.containsKey("cnf")) {
            throw OAuthException.token("sender_constrained");
        }
        return azp == null ? issuer.audience : (String) azp;
    }

    private static List<String> scope(Map<String, Object> claims) {
        Object scope = claims.get("scope") == null ? claims.get("scp") : claims.get("scope");
        if (scope instanceof List<?> names) {
            return Scopes.names(names.stream().flatMap(name -> name instanceof String text ? Stream.of(text) : Stream.empty())
                    .collect(Collectors.joining(" ")));
        }
        return Scopes.names(scope);
    }
}
