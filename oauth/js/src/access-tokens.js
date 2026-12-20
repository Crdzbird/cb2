import { OAuthError } from "./error.js";
import { narrowScope, scopeNames } from "./scope.js";

/** Keeps access tokens apart from other cb2 tokens made with the same key. */
const IMPLICIT = "cb2-oauth access token";
const OWN = ["iss", "sub", "aud", "exp", "nbf", "iat", "jti", "cnf", "client_id", "scope", "origin"];

const seconds = () => Math.floor(Date.now() / 1000);
const timeText = (at) => new Date(at * 1000).toISOString();

/** A list of keys as something that finds one by its id. */
function finder(keys) {
    if (typeof keys?.find === "function" && !Array.isArray(keys)) return keys;
    const byId = new Map(keys.map((key) => [key.keyId, key]));
    if (byId.has(null) || byId.size !== keys.length) throw new TypeError("every key needs an id of its own");
    return { find: (id) => byId.get(id) };
}

/** Issues and checks OAuth access tokens in the cb2 format. */
export class AccessTokens {
    #cb2;
    #issuer;
    #keys;
    #current;
    #lifetime;
    #clock;

    /**
     * keys are the keys accepted, the first of them the one that issues: a
     * LocalKey for cb2.local, a SecretKey for cb2.public. A service that only
     * checks gives PublicKeys, or remoteKeys().
     */
    constructor(cb2, { issuer, keys, lifetime = 900, clock = seconds }) {
        if (!issuer) throw new TypeError("an issuer is required");
        this.#cb2 = cb2;
        this.#issuer = issuer;
        this.#keys = finder(keys);
        this.#current = Array.isArray(keys) ? keys[0] : undefined;
        this.#lifetime = lifetime;
        this.#clock = clock;
    }

    get issuer() {
        return this.#issuer;
    }

    /** Makes an access token; what it returns beside the token is for the answer of a token endpoint. */
    issue({ subject, clientId, audience, scope, lifetime = this.#lifetime, notAfter = Infinity, cnf, claims = {} }) {
        const taken = Object.keys(claims).find((name) => OWN.includes(name) && name !== "origin");
        if (taken) throw new TypeError(`${taken} is not a claim of your own`);
        const now = this.#clock();
        const end = Math.min(now + lifetime, Math.floor(notAfter));
        if (end <= now) throw new OAuthError("invalid_token", "expired");
        const names = scopeNames(scope);
        const all = {
            iss: this.#issuer,
            sub: subject,
            aud: audience,
            exp: timeText(end),
            iat: timeText(now),
            jti: crypto.randomUUID(),
            ...(cnf && { cnf }),
            client_id: clientId,
            ...(names.length && { scope: names.join(" ") }),
            ...claims,
        };
        return { token: this.#make(all), expiresIn: end - now, scope: names.join(" ") };
    }

    #make(claims) {
        const key = this.#current;
        const { LocalKey, SecretKey, Token } = this.#cb2;
        if (key instanceof LocalKey) return Token.seal(key, claims, IMPLICIT);
        if (key instanceof SecretKey) return Token.sign(key, claims, IMPLICIT);
        throw new TypeError("these keys can check tokens and not issue them");
    }

    /**
     * Opens an access token made for audience, which may be a list, and gives
     * its claims. scope names what the token must allow. For a token tied to
     * a client, rules carries proof, request and proofReplay.
     */
    async verify(token, { audience, scope, rules = {} }) {
        if (!audience?.length) throw new TypeError("an audience is required");
        const claims = this.#open(token, await this.#key(token), {
            ...rules,
            issuer: this.#issuer,
            now: this.#clock(),
            allow_any_issuer: false,
            allow_any_audience: Array.isArray(audience),
            audience: Array.isArray(audience) ? undefined : audience,
        });
        if (Array.isArray(audience) && !audience.includes(claims.aud)) throw new OAuthError("invalid_token", "audience_mismatch");
        if (scope !== undefined) {
            try {
                narrowScope(scopeNames(claims.scope), scope);
            } catch (cause) {
                throw new OAuthError("insufficient_scope", "scope", { cause });
            }
        }
        return claims;
    }

    async #key(token) {
        const id = this.#peek(token);
        const key = id === null ? undefined : await this.#keys.find(id);
        if (!key) throw new OAuthError("invalid_token", "invalid");
        return key;
    }

    #peek(token) {
        try {
            return this.#cb2.Token.peekKeyId(token);
        } catch (cause) {
            throw new OAuthError("invalid_token", "invalid", { cause });
        }
    }

    #open(token, key, rules) {
        const { LocalKey, SecretKey, Token } = this.#cb2;
        try {
            if (key instanceof LocalKey) return Token.open(token, key, rules, IMPLICIT);
            return Token.verify(token, key instanceof SecretKey ? this.#publicOf(key) : key, rules, IMPLICIT);
        } catch (cause) {
            if (typeof cause.code !== "number" || ["argument", "rules_incomplete", "internal"].includes(cause.name)) throw cause;
            throw new OAuthError("invalid_token", cause.name, { cause });
        }
    }

    #publics = new WeakMap();

    #publicOf(secret) {
        if (!this.#publics.has(secret)) this.#publics.set(secret, secret.publicKey());
        return this.#publics.get(secret);
    }
}
