import { exportJWK, importPKCS8 } from "jose";
import { AccessTokens } from "./access-tokens.js";
import { changed } from "./draft.js";
import { Exchange } from "./exchange.js";
import { HandOut } from "./hand-out.js";
import { introspect } from "./introspection.js";
import { JwtVerifier } from "./jwt-verifier.js";
import { keyList, remoteKeys } from "./key-list.js";
import { scopeNames, narrowScope } from "./scope.js";
import { services } from "./services.js";
import { tokenEndpoint } from "./token-endpoint.js";

const REGISTERED = new Set(["iss", "sub", "aud", "exp", "nbf", "iat", "jti", "cnf", "client_id", "scope", "origin"]);
const PRIVATE = new Set(["d", "p", "q", "dp", "dq", "qi", "oth", "k"]);

/** The token itself, of a token or of a whole Authorization header. */
const bare = (token) => (typeof token === "string" ? token.replace(/^Bearer +/i, "") : "");

/**
 * Everything of this package behind one object: JWTs become cb2 tokens, cb2
 * tokens become JWTs, and either can be changed on the way.
 */
export class Bridge {
    #cb2;
    #keys;
    #tokens;
    #exchange;
    #names;
    #services;
    #partners;
    #signing;
    #change;
    #clock;
    #handOut;

    /**
     * issuer is your own name in the tokens. key is the kcb2 text of your
     * key, or a list of them of which the first makes tokens; a service that
     * only checks gives keysAt, an address, in its place. trust are the login
     * providers, services what tokens may be for, partners the outside
     * services that get a JWT, and signing { key, keyId, algorithm } signs
     * it. change sees every token before it is made.
     */
    constructor(cb2, { issuer, key, keysAt, trust = [], services: names, partners, signing, change, lifetime, clock }) {
        const time = clock && { clock };
        this.#cb2 = cb2;
        this.#keys = keysAt ? undefined : [key].flat().map((text) => this.#read(text));
        this.#tokens = new AccessTokens(cb2, { issuer, keys: this.#keys ?? remoteKeys(cb2, keysAt), ...(lifetime && { lifetime }), ...time });
        this.#services = services(names);
        this.#names = Array.isArray(names) ? names : Object.keys(names);
        this.#change = change;
        this.#clock = time;
        this.#partners = partners;
        this.#signing = signing && { ...signing, issuer };
        if (!partners !== !signing) throw new TypeError("partners and signing go together");
        if (trust.length) {
            const jwts = new JwtVerifier({ issuers: trust, ...time });
            this.#exchange = new Exchange({ jwts, tokens: this.#tokens, audiences: names, change });
        }
    }

    #read(text) {
        if (String(text).startsWith("kcb2.secret.")) return this.#cb2.SecretKey.fromPaserk(text);
        if (String(text).startsWith("kcb2.local.")) return this.#cb2.LocalKey.fromPaserk(text);
        throw new TypeError("key is the kcb2.local or kcb2.secret text of your key");
    }

    /** A provider's JWT becomes a cb2 token for a service. options are scope, change, nonce, proofChecked and kind. */
    async fromJwt(jwt, service, options) {
        if (!this.#exchange) throw new TypeError("trust names no login provider");
        return (await this.#exchange.exchange(bare(jwt), { ...options, audience: service })).token;
    }

    /** A cb2 token becomes a JWT for a partner. options are scope, change and rules. */
    async toJwt(token, partner, options) {
        const way = await this.#out();
        return (await way.exchange(bare(token), { ...options, audience: partner })).token;
    }

    /**
     * A cb2 token becomes another one, for the same or another service. change
     * says what is different; it still ends when the old one does. options
     * are scope and rules.
     */
    async change(token, service, change, { scope, rules } = {}) {
        const { scopes, lifetime } = this.#services.get(service);
        const from = await this.#tokens.verify(bare(token), { audience: this.#names, rules });
        const draft = await changed({
            kind: "cb2",
            audience: service,
            subject: from.sub,
            clientId: from.client_id,
            scope: narrowScope(scopeNames(from.scope), scope, scopes),
            lifetime,
            claims: Object.fromEntries(Object.entries(from).filter(([name]) => !REGISTERED.has(name))),
        }, from, [this.#change, change]);
        return this.#tokens.issue({
            ...draft,
            audience: service,
            scope: draft.scope.join(" "),
            notAfter: Date.parse(from.exp) / 1000,
            cnf: from.cnf,
            claims: { ...draft.claims, ...(from.origin && { origin: from.origin }) },
        }).token;
    }

    /** A new cb2 token for a user you signed in yourself. options are clientId, scope, lifetime, cnf and claims. */
    async issue(user, service, { clientId = "own", scope = "", lifetime, cnf, claims = {} } = {}) {
        const limits = this.#services.get(service);
        const draft = await changed({
            kind: "cb2",
            audience: service,
            subject: user,
            clientId,
            scope: narrowScope(scopeNames(scope), scope, limits.scopes),
            lifetime: lifetime ?? limits.lifetime,
            claims: { ...claims },
        }, {}, [this.#change]);
        return this.#tokens.issue({ ...draft, audience: service, scope: draft.scope.join(" "), cnf }).token;
    }

    /** The claims of a cb2 token, or of an Authorization header with one, for the service that asks. options are scope and rules. */
    open(token, service, options) {
        return this.#tokens.verify(bare(token), { ...options, audience: service });
    }

    /** What to tell a service that asks whether a token is good (RFC 7662). */
    introspect(token, service) {
        return introspect(this.#tokens, bare(token), { audience: service });
    }

    /** Answers a request to a token endpoint (RFC 8693) in both directions. options are nonce. */
    async answer(form, { nonce } = {}) {
        return tokenEndpoint(form, { exchange: this.#exchange, handOut: this.#partners && await this.#out(), nonce });
    }

    /** The public half of your signing key as a JSON Web Key Set, for your partners. */
    async jwks() {
        const { key, keyId, algorithm } = this.#required();
        const jwk = isJwk(key) ? key : await exportJWK(await this.#private());
        const open = Object.fromEntries(Object.entries(jwk).filter(([name]) => !PRIVATE.has(name) && name !== "key_ops" && name !== "ext"));
        return { keys: [{ ...open, kid: keyId, alg: algorithm, use: "sig" }] };
    }

    /** Your public cb2 keys, for services that check cb2.public tokens with keysAt. */
    publicKeys() {
        return keyList(this.#cb2, this.#keys ?? []);
    }

    #required() {
        if (!this.#signing) throw new TypeError("partners and signing are needed to hand out JWTs");
        return this.#signing;
    }

    async #private() {
        const { key, algorithm } = this.#required();
        return typeof key === "string" ? importPKCS8(key, algorithm, { extractable: true }) : key;
    }

    async #out() {
        const key = await this.#private();
        this.#handOut ??= new HandOut({
            tokens: this.#tokens,
            accepts: this.#names,
            signing: { ...this.#signing, key },
            audiences: this.#partners,
            change: this.#change,
            ...this.#clock,
        });
        return this.#handOut;
    }
}

const isJwk = (key) => typeof key?.kty === "string";
