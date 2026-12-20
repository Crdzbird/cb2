package com.cipherbird.cb2.oauth;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSObject;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.factories.DefaultJWSVerifierFactory;
import com.nimbusds.jose.jwk.AsymmetricJWK;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.OctetKeyPair;
import java.text.ParseException;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/** A public key of a provider. */
record JwtKey(JWK key) {
    private static final String ANY_TENANT = "{tenantid}";
    private static final Pattern TENANT = Pattern.compile("[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}");

    /** The keys for signatures of this issuer in a JSON Web Key Set; one that cannot be read is left out. */
    static Map<String, JwtKey> read(List<Map<String, Object>> entries, String issuer) {
        Map<String, JwtKey> all = new HashMap<>();
        for (Map<String, Object> entry : entries) {
            boolean signs = "sig".equals(entry.getOrDefault("use", "sig"));
            if (!signs || !(entry.get("kid") instanceof String id) || !isFor(entry.get("issuer"), issuer)) {
                continue;
            }
            try {
                all.put(id, new JwtKey(JWK.parse(entry)));
            } catch (ParseException e) {
                all.remove(id);
            }
        }
        return all;
    }

    /** Whether a key that says whose it is belongs to this issuer. {tenantid} stands for any tenant of Microsoft Entra. */
    private static boolean isFor(Object owner, String issuer) {
        if (owner == null || owner.equals(issuer)) {
            return true;
        }
        String text = owner.toString();
        int at = text.indexOf(ANY_TENANT);
        if (at < 0) {
            return false;
        }
        String after = text.substring(at + ANY_TENANT.length());
        int end = issuer.length() - after.length();
        return end >= at && issuer.startsWith(text.substring(0, at)) && issuer.endsWith(after)
                && TENANT.matcher(issuer.substring(at, end)).matches();
    }

    boolean signed(String token) {
        try {
            JWSObject jws = JWSObject.parse(token);
            boolean right = key.getAlgorithm() == null || key.getAlgorithm().equals(jws.getHeader().getAlgorithm());
            return right && jws.verify(verifier(jws.getHeader()));
        } catch (ParseException | JOSEException | IllegalArgumentException | IllegalStateException e) {
            return false;
        }
    }

    private JWSVerifier verifier(JWSHeader header) throws JOSEException {
        if (key instanceof OctetKeyPair pair) {
            return new com.nimbusds.jose.crypto.Ed25519Verifier(pair.toPublicJWK());
        }
        if (key instanceof AsymmetricJWK pair) {
            return new DefaultJWSVerifierFactory().createJWSVerifier(header, pair.toPublicKey());
        }
        throw new JOSEException("not a public key");
    }
}
