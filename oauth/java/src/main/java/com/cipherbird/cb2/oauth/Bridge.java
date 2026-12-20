package com.cipherbird.cb2.oauth;

import com.cipherbird.cb2.LocalKey;
import com.cipherbird.cb2.SecretKey;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWK;
import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * Everything of this library behind one object: JWTs become cb2 tokens, cb2
 * tokens become JWTs, and either can be changed on the way. Safe to share
 * between threads.
 */
public final class Bridge {
    private static final Pattern BEARER = Pattern.compile("^Bearer +", Pattern.CASE_INSENSITIVE);

    private final AccessTokens tokens;
    private final SecretKey[] pairs;
    private final Map<String, Service> services;
    private final Change change;
    private final Exchange exchange;
    private final HandOut handOut;
    private final Signing signing;

    private Bridge(Builder given) {
        this.pairs = given.texts.stream().allMatch(text -> text.startsWith("kcb2.secret."))
                ? given.texts.stream().map(SecretKey::fromPaserk).toArray(SecretKey[]::new)
                : new SecretKey[0];
        this.tokens = new AccessTokens(given.issuer, given.keys(pairs));
        this.services = Service.required(given.services);
        this.change = given.change;
        this.exchange = given.trust.isEmpty()
                ? null
                : new Exchange(new JwtVerifier(given.trust.toArray(JwtIssuer[]::new)), tokens, services).change(change);
        this.signing = given.key == null ? null : new Signing(given.issuer, given.key, given.algorithm);
        this.handOut = signing == null
                ? null
                : new HandOut(tokens, services.keySet(), signing, given.partners).change(change);
    }

    /**
     * Starts a bridge.
     *
     * @param issuer your own name in the tokens
     * @return the builder
     */
    public static Builder builder(String issuer) {
        return new Builder(issuer);
    }

    /**
     * A provider's JWT becomes a cb2 token.
     *
     * @param jwt the JWT, or a whole Authorization header with it
     * @param service the service the token is for
     * @return the token
     * @throws OAuthException when it is refused
     */
    public String fromJwt(String jwt, String service) {
        return fromJwt(jwt, service, new Options());
    }

    /**
     * A provider's JWT becomes a cb2 token.
     *
     * @param jwt the JWT, or a whole Authorization header with it
     * @param service the service the token is for
     * @param options what is special about this call
     * @return the token
     * @throws OAuthException when it is refused
     */
    public String fromJwt(String jwt, String service, Options options) {
        if (exchange == null) {
            throw new IllegalStateException("no login provider is trusted");
        }
        return exchange.swap(bare(jwt), service, options.scope, options.checks, options.change).token();
    }

    /**
     * A cb2 token becomes a JWT.
     *
     * @param token the token, or a whole Authorization header with it
     * @param partner the partner the JWT is for
     * @return the JWT
     * @throws OAuthException when it is refused
     */
    public String toJwt(String token, String partner) {
        return toJwt(token, partner, new Options());
    }

    /**
     * A cb2 token becomes a JWT.
     *
     * @param token the token, or a whole Authorization header with it
     * @param partner the partner the JWT is for
     * @param options what is special about this call
     * @return the JWT
     * @throws OAuthException when it is refused
     */
    public String toJwt(String token, String partner, Options options) {
        requirePartners();
        return handOut.swap(bare(token), partner, options.scope, options.rules, options.change).token();
    }

    /**
     * A cb2 token becomes another one, for the same or another service. It
     * ends when the old one does.
     *
     * @param token the token, or a whole Authorization header with it
     * @param service the service the new token is for
     * @param options with the change
     * @return the new token
     * @throws OAuthException when it is refused
     */
    public String change(String token, String service, Options options) {
        Service limits = Service.in(services, service);
        Map<String, Object> old = tokens.verifyAny(bare(token), services.keySet(), options.rules);
        Draft draft = new Draft(false, service, (String) old.get("sub"), (String) old.get("client_id"))
                .scope(Scopes.narrow(AccessTokens.scopes(old), options.scope, limits.scopes()))
                .lifetime(limits.lifetime());
        old.forEach((name, value) -> {
            if (!Grant.OWN.contains(name) && !"origin".equals(name)) {
                draft.claim(name, value);
            }
        });
        Grant grant = draft.changed(old, change, options.change).grant()
                .notAfter(Introspection.seconds(old.get("exp")))
                .cnf((String) old.get("cnf"));
        if (old.containsKey("origin")) {
            grant.claim("origin", old.get("origin"));
        }
        return tokens.issue(grant).token();
    }

    /**
     * A new cb2 token for a user you signed in yourself.
     *
     * @param grant what it says
     * @return the token
     * @throws OAuthException for a service that was not named
     */
    public String issue(Grant grant) {
        Service limits = Service.in(services, grant.audience);
        Draft draft = new Draft(false, grant.audience, grant.subject, grant.clientId)
                .scope(Scopes.narrow(Scopes.names(grant.scope), grant.scope, limits.scopes()))
                .lifetime(grant.lifetime == null ? limits.lifetime() : grant.lifetime);
        grant.claims.forEach(draft::claim);
        return tokens.issue(draft.changed(Map.of(), change).grant().notAfter(grant.notAfter).cnf(grant.cnf)).token();
    }

    /**
     * Opens a cb2 token.
     *
     * @param token the token, or a whole Authorization header with it
     * @param service the service that asks
     * @return its claims
     * @throws OAuthException when it is refused
     */
    public Map<String, Object> open(String token, String service) {
        return open(token, service, new Options());
    }

    /**
     * Opens a cb2 token.
     *
     * @param token the token, or a whole Authorization header with it
     * @param service the service that asks
     * @param options the scopes it has to allow, or the proof of a tied token
     * @return its claims
     * @throws OAuthException when it is refused
     */
    public Map<String, Object> open(String token, String service, Options options) {
        return tokens.verify(bare(token), service, options.scope, options.rules);
    }

    /**
     * What to tell a service that asks whether a token is good (RFC 7662).
     *
     * @param token the token
     * @param service the service that asks, which you have authenticated
     * @return the members of the answer
     */
    public Map<String, Object> introspect(String token, String service) {
        return Introspection.answer(tokens, bare(token), service);
    }

    /**
     * Answers a request to a token endpoint (RFC 8693) in both directions.
     *
     * @param form the body of the request
     * @param nonce the nonce of the login an ID token is from, or null
     * @return the answer
     */
    public TokenEndpoint.Answer answer(String form, String nonce) {
        return new TokenEndpoint(exchange, handOut).answer(form, nonce);
    }

    /**
     * The public half of your signing key as a JSON Web Key Set, for your partners.
     *
     * @return the JSON text
     */
    public String jwks() {
        requirePartners();
        Map<String, Object> key = signing.key().toPublicJWK().toJSONObject();
        key.put("alg", signing.algorithm().getName());
        key.put("use", "sig");
        return Json.write(Map.of("keys", List.of(key)));
    }

    /**
     * The document with your public cb2 keys, for services that check
     * cb2.public tokens with {@link Builder#keysAt}.
     *
     * @return the JSON text
     */
    public String publicKeys() {
        return AccessKeys.publish(pairs);
    }

    private void requirePartners() {
        if (handOut == null) {
            throw new IllegalStateException("partners are needed to hand out JWTs");
        }
    }

    private static String bare(String token) {
        return token == null ? null : BEARER.matcher(token).replaceFirst("");
    }

    /** Collects what a {@link Bridge} needs. */
    public static final class Builder {
        private final String issuer;
        private final List<JwtIssuer> trust = new ArrayList<>();
        private List<String> texts = List.of();
        private URI keysAt;
        private Map<String, Service> services = Map.of();
        private Map<String, Service> partners = Map.of();
        private JWK key;
        private JWSAlgorithm algorithm;
        private Change change;

        private Builder(String issuer) {
            this.issuer = issuer;
        }

        /**
         * Sets your keys by their kcb2.local or kcb2.secret texts, all of one kind.
         *
         * @param all the texts; the first makes tokens, all are accepted
         * @return this
         */
        public Builder key(String... all) {
            this.texts = List.of(all);
            return this;
        }

        /**
         * For a service that only checks: sets the address of the issuer's
         * {@link Bridge#publicKeys}, in place of a key.
         *
         * @param address an https address, or http on this computer
         * @return this
         */
        public Builder keysAt(URI address) {
            this.keysAt = address;
            return this;
        }

        /**
         * Adds login providers whose JWTs you take; see {@link Providers}.
         *
         * @param providers the providers
         * @return this
         */
        public Builder trust(JwtIssuer... providers) {
            trust.addAll(List.of(providers));
            return this;
        }

        /**
         * Names what tokens may be for.
         *
         * @param names the names
         * @return this
         */
        public Builder services(String... names) {
            return services(Service.named(names));
        }

        /**
         * Names what tokens may be for, with limits.
         *
         * @param all the services by name
         * @return this
         */
        public Builder services(Map<String, Service> all) {
            this.services = all;
            return this;
        }

        /**
         * Names the outside services that get a JWT.
         *
         * @param privateKey a key pair made for this alone, with a key id
         * @param with the algorithm, such as ES256
         * @param names the names of the partners
         * @return this
         */
        public Builder partners(JWK privateKey, JWSAlgorithm with, String... names) {
            return partners(privateKey, with, Service.named(names));
        }

        /**
         * Names the outside services that get a JWT, with limits.
         *
         * @param privateKey a key pair made for this alone, with a key id
         * @param with the algorithm, such as ES256
         * @param all the partners by name
         * @return this
         */
        public Builder partners(JWK privateKey, JWSAlgorithm with, Map<String, Service> all) {
            this.key = privateKey;
            this.algorithm = with;
            this.partners = all;
            return this;
        }

        /**
         * Sets what sees every token before it is made, and may alter it.
         *
         * @param every the change
         * @return this
         */
        public Builder change(Change every) {
            this.change = every;
            return this;
        }

        /**
         * Makes the bridge.
         *
         * @return the bridge
         */
        public Bridge build() {
            if (texts.isEmpty() == (keysAt == null)) {
                throw new IllegalArgumentException("give either key or keysAt");
            }
            return new Bridge(this);
        }

        private AccessKeys keys(SecretKey... pairs) {
            if (keysAt != null) {
                return AccessKeys.at(keysAt);
            }
            if (pairs.length > 0) {
                return AccessKeys.signing(pairs[0], Stream.of(pairs).skip(1).toArray(SecretKey[]::new));
            }
            if (!texts.stream().allMatch(text -> text.startsWith("kcb2.local."))) {
                throw new IllegalArgumentException("keys are all kcb2.local or all kcb2.secret texts");
            }
            LocalKey[] all = texts.stream().map(LocalKey::fromPaserk).toArray(LocalKey[]::new);
            return AccessKeys.shared(all[0], Stream.of(all).skip(1).toArray(LocalKey[]::new));
        }
    }
}
