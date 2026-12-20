package com.cipherbird.cb2.oauth;

import com.cipherbird.cb2.Rules;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSObject;
import com.nimbusds.jose.Payload;
import com.nimbusds.jose.crypto.factories.DefaultJWSSignerFactory;
import java.time.Clock;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/** Way 3: swaps a cb2 access token for a short JWT that an outside service understands. */
public final class HandOut {
    private static final long LIFETIME = 300;

    private final AccessTokens tokens;
    private final Set<String> accepts;
    private final Signing signing;
    private final Map<String, Service> services;
    private final Clock clock;
    private final List<String> copy;
    private Change change;

    /**
     * A hand-out. Its JWTs live five minutes unless the service says otherwise.
     *
     * @param tokens opens the cb2 tokens
     * @param accepts the audiences whose tokens may be swapped
     * @param signing how the JWT is signed
     * @param services the outside services, by name
     * @param copy the names of claims to take along
     */
    public HandOut(AccessTokens tokens, Collection<String> accepts, Signing signing, Map<String, Service> services, String... copy) {
        this(tokens, accepts, signing, services, Clock.systemUTC(), copy);
    }

    HandOut(AccessTokens tokens, Collection<String> accepts, Signing signing, Map<String, Service> services, Clock clock, String... copy) {
        if (accepts.isEmpty()) {
            throw new IllegalArgumentException("name the audiences whose tokens may be swapped");
        }
        this.tokens = tokens;
        this.accepts = Set.copyOf(accepts);
        this.signing = signing;
        this.services = Service.required(services);
        this.clock = clock;
        this.copy = List.of(copy);
    }

    /**
     * Sets what sees every JWT before it is made, and may alter it. Set it before the first use.
     *
     * @param every the change
     * @return this
     */
    public HandOut change(Change every) {
        this.change = every;
        return this;
    }

    /**
     * Swaps a cb2 access token.
     *
     * @param token the token
     * @param audience the outside service
     * @param scope fewer scopes than the token has, separated by one space, or null for all
     * @param rules new rules for this call, with the proof of a token tied to a client
     * @return the JWT
     * @throws OAuthException when it is refused
     */
    public Issued exchange(String token, String audience, String scope, Rules rules) {
        return swap(token, audience, scope, rules, null);
    }

    Issued swap(String token, String audience, String scope, Rules rules, Change only) {
        Service service = Service.in(services, audience);
        Map<String, Object> old = tokens.verifyAny(token, accepts, rules);
        Draft draft = new Draft(true, audience, (String) old.get("sub"), (String) old.get("client_id"))
                .scope(Scopes.narrow(AccessTokens.scopes(old), scope, service.scopes()))
                .lifetime(service.lifetime() == null ? LIFETIME : service.lifetime());
        copy.stream().filter(old::containsKey).forEach(name -> draft.claim(name, old.get(name)));
        draft.changed(old, change, only);
        long now = clock.instant().getEpochSecond();
        long lifetime = draft.lifetime() == null ? LIFETIME : draft.lifetime();
        long end = Math.min(now + lifetime, Introspection.seconds(old.get("exp")));
        if (end <= now) {
            throw OAuthException.token("expired");
        }
        String names = draft.scopeText();
        Map<String, Object> claims = new LinkedHashMap<>(draft.claims());
        claims.put("iss", signing.issuer());
        claims.put("sub", draft.subject());
        claims.put("aud", audience);
        claims.put("exp", end);
        claims.put("iat", now);
        claims.put("jti", UUID.randomUUID().toString());
        claims.put("client_id", draft.clientId());
        if (!names.isEmpty()) {
            claims.put("scope", names);
        }
        return new Issued(sign(claims), end - now, names);
    }

    private String sign(Map<String, Object> claims) {
        JWSHeader header = new JWSHeader.Builder(signing.algorithm())
                .type(new JOSEObjectType(JwtIssuer.ACCESS_TOKEN)).keyID(signing.key().getKeyID()).build();
        JWSObject jws = new JWSObject(header, new Payload(claims));
        try {
            jws.sign(new DefaultJWSSignerFactory().createJWSSigner(signing.key(), signing.algorithm()));
        } catch (JOSEException e) {
            throw new IllegalStateException("the JWT could not be signed", e);
        }
        return jws.serialize();
    }
}
