package com.cipherbird.cb2.oauth;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWK;

/**
 * How the JWT of {@link HandOut} is signed.
 *
 * @param issuer your issuer, as the outside service knows it
 * @param key a private key with a key id
 * @param algorithm the algorithm of a key pair
 */
public record Signing(String issuer, JWK key, JWSAlgorithm algorithm) {
    /** Refuses a key without an id, a public key and a shared secret. */
    public Signing {
        boolean pair = JWSAlgorithm.Family.SIGNATURE.contains(algorithm);
        if (!Json.isText(issuer) || !Json.isText(key.getKeyID()) || !key.isPrivate() || !pair) {
            throw new IllegalArgumentException("signing needs an issuer, a private key with an id and the algorithm of a key pair");
        }
    }
}
