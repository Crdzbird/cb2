package com.cipherbird.cb2.oauth;

import com.nimbusds.jose.JWSAlgorithm;
import java.net.URI;
import java.text.ParseException;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.stream.Stream;

/**
 * A login provider whose tokens are accepted. Set its algorithms and where
 * its keys are before it goes to a {@link JwtVerifier}.
 */
public final class JwtIssuer {
    static final String ACCESS_TOKEN = "at+jwt";
    private static final String ED25519 = "com.google.crypto.tink.subtle.Ed25519Verify";

    final String name;
    final String audience;
    final boolean signIn;
    final Set<String> algorithms = new LinkedHashSet<>();
    final Set<String> clients = new LinkedHashSet<>();
    String type;
    Function<String, JwtKey> keys;
    String prefix;
    Function<Map<String, Object>, String> subject;
    Function<Map<String, Object>, List<String>> scopes = claims -> List.of();

    private JwtIssuer(String name, String audience, boolean signIn, String type) {
        if (!Json.isText(name) || !Json.isText(audience)) {
            throw new IllegalArgumentException("an issuer needs its name and an audience");
        }
        this.name = name;
        this.audience = audience;
        this.signIn = signIn;
        this.type = type;
        this.clients.add(audience);
    }

    /**
     * A provider whose access tokens are taken. Their typ has to be at+jwt
     * unless {@link #type} says otherwise.
     *
     * @param issuer its exact iss
     * @param audience the name of your service it writes into aud
     * @return the issuer
     */
    public static JwtIssuer accessTokens(String issuer, String audience) {
        return new JwtIssuer(issuer, audience, false, ACCESS_TOKEN);
    }

    /**
     * A provider whose ID tokens are taken, for signing in. Their typ has to
     * be JWT unless {@link #type} says otherwise.
     *
     * @param issuer its exact iss
     * @param clientId the id of your client there
     * @return the issuer
     */
    public static JwtIssuer idTokens(String issuer, String clientId) {
        return new JwtIssuer(issuer, clientId, true, "jwt");
    }

    /**
     * Sets the signatures accepted. The token never chooses. EdDSA needs
     * com.google.crypto.tink:tink beside this library, as Nimbus does.
     *
     * @param names such as RS256; only algorithms of a key pair
     * @return this
     */
    public JwtIssuer algorithms(String... names) {
        algorithms.clear();
        for (String algorithm : names) {
            if (!JWSAlgorithm.Family.SIGNATURE.contains(JWSAlgorithm.parse(algorithm))) {
                throw new IllegalArgumentException(algorithm + " is not a signature with a key pair");
            }
            if ("EdDSA".equals(algorithm) && !present(ED25519)) {
                throw new IllegalArgumentException("EdDSA needs com.google.crypto.tink:tink");
            }
            algorithms.add(algorithm);
        }
        return this;
    }

    /**
     * Sets the address of the provider's JSON Web Key Set.
     *
     * @param address an https address, or http on this computer
     * @return this
     */
    public JwtIssuer keysAt(URI address) {
        this.keys = new RemoteKeys<>(address, entries -> JwtKey.read(entries, name), System::nanoTime)::find;
        return this;
    }

    /**
     * Sets the keys themselves, in place of an address.
     *
     * @param keySet a JSON Web Key Set
     * @return this
     */
    public JwtIssuer keys(String keySet) {
        try {
            this.keys = JwtKey.read(RemoteKeys.entries(Json.parse(keySet)), name)::get;
        } catch (ParseException e) {
            throw new IllegalArgumentException("not a JSON Web Key Set", e);
        }
        return this;
    }

    /**
     * Sets the typ in the header of the provider's tokens.
     *
     * @param typ such as JWT, which many providers write
     * @return this
     */
    public JwtIssuer type(String typ) {
        this.type = JwtVerifier.typeName(typ);
        return this;
    }

    /**
     * Sets a name that goes before its users, as in google|123, so that no
     * user of one provider is taken for a user of another.
     *
     * @param word the name
     * @return this
     */
    public JwtIssuer named(String word) {
        this.prefix = word;
        return this;
    }

    String subjectOf(Map<String, Object> claims) {
        if (subject != null) {
            return subject.apply(claims);
        }
        return prefix == null ? (String) claims.get("sub") : prefix + "|" + claims.get("sub");
    }

    /**
     * Sets how the subject of your token itself is made. With more than one
     * issuer each needs this or a name of its own, see {@link #named}.
     *
     * @param make from the claims to the subject
     * @return this
     */
    public JwtIssuer subject(Function<Map<String, Object>, String> make) {
        this.subject = make;
        return this;
    }

    /**
     * For ID tokens: other clients of yours that may stand in azp, such as a phone app.
     *
     * @param ids their ids
     * @return this
     */
    public JwtIssuer clients(String... ids) {
        requireSignIn();
        clients.addAll(List.of(ids));
        return this;
    }

    /**
     * For ID tokens: the scopes a user who signed in gets. None unless this is set.
     *
     * @param names the scopes
     * @return this
     */
    public JwtIssuer scopes(String... names) {
        List<String> all = Stream.of(names).toList();
        return scopes(claims -> all);
    }

    /**
     * For ID tokens: the scopes a user who signed in gets, by who it is.
     *
     * @param give from the claims to the scopes
     * @return this
     */
    public JwtIssuer scopes(Function<Map<String, Object>, List<String>> give) {
        requireSignIn();
        this.scopes = give;
        return this;
    }

    private void requireSignIn() {
        if (!signIn) {
            throw new IllegalStateException("clients and scopes are for an issuer of ID tokens");
        }
    }

    private static boolean present(String className) {
        try {
            Class.forName(className, false, JwtIssuer.class.getClassLoader());
            return true;
        } catch (ClassNotFoundException e) {
            return false;
        }
    }
}
