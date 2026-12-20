import { base64url, compactVerify, createLocalJWKSet, createRemoteJWKSet, decodeProtectedHeader } from "jose";
import { keyAddress } from "./address.js";
import { OAuthError } from "./error.js";
import { scopeNames } from "./scope.js";

const MAX_LENGTH = 16384;
const ALGORITHMS = new Set([
    "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512",
    "EdDSA", "Ed25519", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
]);
const ID_TOKEN_CLAIMS = ["nonce", "at_hash", "c_hash", "s_hash"];
const CLIENT_CLAIMS = ["client_id", "azp", "appid", "cid"];
const ANY_TENANT = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const NO_KEY = new Set(["ERR_JWKS_NO_MATCHING_KEY", "ERR_JWKS_MULTIPLE_MATCHING_KEYS", "ERR_JOSE_NOT_SUPPORTED"]);

const ACCESS_TOKEN = "at+jwt";

const refuse = (reason, cause) => new OAuthError("invalid_token", reason, { cause });
const isObject = (value) => typeof value === "object" && value !== null && !Array.isArray(value);
const isText = (value) => typeof value === "string" && value !== "";
const decoder = new TextDecoder("utf-8", { fatal: true });

/** The payload, read before the signature is checked only to find out whose key to use. */
function unverified(token) {
    const parts = token.split(".");
    if (parts.length !== 3) throw refuse("malformed");
    try {
        const header = decodeProtectedHeader(token);
        const payload = JSON.parse(decoder.decode(base64url.decode(parts[1])));
        if (isObject(payload) && header.crit === undefined) return { header, payload };
    } catch (cause) {
        throw refuse("malformed", cause);
    }
    throw refuse("malformed");
}

/** application/at+jwt and at+jwt are the same type. */
const typeName = (typ) => (isText(typ) ? typ.toLowerCase().replace(/^application\//, "") : "");

/** Whether a key that says whose it is belongs to this issuer. {tenantid} stands for any tenant of Microsoft Entra. */
function keyIsFor(owner, issuer) {
    if (owner === undefined || owner === issuer) return true;
    const [before, after] = String(owner).split("{tenantid}");
    return after !== undefined && issuer.startsWith(before) && issuer.endsWith(after)
        && ANY_TENANT.test(issuer.slice(before.length, issuer.length - after.length));
}

function prepared({ issuer, audience, algorithms, jwks, jwksUri, accepts = "access_token", type, name, subject, clients, scopes = [] }) {
    if (!isText(issuer) || !isText(audience)) throw new TypeError("an issuer needs its name and an audience");
    if (!Array.isArray(algorithms) || !algorithms.length || algorithms.some((name) => !ALGORITHMS.has(name)))
        throw new TypeError(`name the algorithms of ${issuer}: ${[...ALGORITHMS].join(", ")}`);
    if (!jwks === !jwksUri) throw new TypeError(`${issuer} needs either jwks or jwksUri`);
    if (accepts !== "access_token" && accepts !== "id_token") throw new TypeError("an issuer accepts access_token or id_token");
    const forSignIn = accepts === "id_token";
    if (!forSignIn && (clients || scopes.length !== 0)) throw new TypeError("clients and scopes are for an issuer that accepts id_token");
    const keys = jwks
        ? createLocalJWKSet(jwks)
        : createRemoteJWKSet(keyAddress(jwksUri), { cooldownDuration: 30_000, cacheMaxAge: 600_000, timeoutDuration: 5_000 });
    return {
        issuer, audience, algorithms, keys, accepts, name, scopes,
        subject: subject ?? (({ sub }) => (name ? `${name}|${sub}` : sub)),
        named: Boolean(subject ?? name),
        type: typeName(type ?? (forSignIn ? "JWT" : ACCESS_TOKEN)),
        clients: [audience, ...clients ?? []],
    };
}

/** The key of the issuer for a token. A list that cannot be fetched is no fault of the token. */
async function keyFor(issuer, header, jws) {
    if (!isText(header.kid)) throw refuse("signature");
    try {
        const key = await issuer.keys(header, jws);
        const { issuer: owner } = issuer.keys.jwks().keys.find(({ kid }) => kid === header.kid);
        if (keyIsFor(owner, issuer.issuer)) return key;
    } catch (cause) {
        throw NO_KEY.has(cause.code) ? refuse("signature", cause) : new OAuthError("temporarily_unavailable", "keys", { cause });
    }
    throw refuse("signature");
}

/** The client of an access token that is none of the things docs/OAUTH.md refuses. */
function accessTokenClient(payload, issuer, { proofChecked }) {
    const marked = payload.typ === "ID" || ID_TOKEN_CLAIMS.some((name) => name in payload);
    if (issuer.type !== ACCESS_TOKEN && marked) throw refuse("id_token");
    const client = CLIENT_CLAIMS.map((name) => payload[name]).find(isText);
    if (!isText(payload.sub) || !client) throw refuse("missing_claim");
    if (payload.cnf !== undefined && !proofChecked) throw refuse("sender_constrained");
    return client;
}

/** The client of an ID token, which has to be yours. */
function idTokenClient(payload, issuer, { nonce }) {
    const { azp, aud } = payload;
    const several = Array.isArray(aud) && aud.length > 1;
    if (azp === undefined ? several : !issuer.clients.includes(azp)) throw refuse("client");
    if ("scope" in payload || "scp" in payload || payload.typ === "Bearer") throw refuse("access_token");
    if (payload.nonce !== nonce) throw refuse("nonce");
    if (!isText(payload.sub)) throw refuse("missing_claim");
    if (payload.cnf !== undefined) throw refuse("sender_constrained");
    return azp ?? issuer.audience;
}

/** The scopes a JWT has, or for an ID token those the issuer is given. */
function scopeOf(payload, { accepts, scopes }) {
    if (accepts === "id_token") return typeof scopes === "function" ? scopes(payload) : scopes;
    const scope = payload.scope ?? payload.scp;
    if (Array.isArray(scope)) return scopeNames(scope.filter(isText).join(" "));
    return scopeNames(isText(scope) ? scope : "");
}

/** Checks the tokens of login providers, which are JWTs, in the order docs/OAUTH.md gives. */
export class JwtVerifier {
    #issuers;
    #clock;
    #skew;

    /**
     * issuers are the providers trusted. With more than one, each needs a
     * name of its own, which goes before its users as in google|123, or
     * subject, a function that makes them distinct.
     */
    constructor({ issuers, clockSkew = 0, clock = () => Math.floor(Date.now() / 1000) }) {
        const list = issuers.map(prepared);
        this.#issuers = new Map(list.map((issuer) => [issuer.issuer, issuer]));
        if (this.#issuers.size !== list.length || !list.length) throw new TypeError("name each issuer once");
        const names = list.filter(({ name }) => name).map(({ name }) => name);
        if (new Set(names).size !== names.length || (list.length > 1 && list.some(({ named }) => !named)))
            throw new TypeError("with more than one issuer each needs a name of its own or subject, so that no user of one is taken for a user of another");
        this.#clock = clock;
        this.#skew = clockSkew;
    }

    /**
     * The claims of the JWT, with subject, clientId and scope read out.
     * proofChecked: the caller checked the proof of a token tied to a
     * client. nonce: the one sent with the login an ID token is from.
     * kind: the kind of token this has to be, when the caller knows.
     */
    async verify(token, { proofChecked = false, nonce, kind } = {}) {
        if (typeof token !== "string") throw refuse("malformed");
        if (token.length > MAX_LENGTH) throw refuse("too_large");
        const { header, payload } = unverified(token);
        const issuer = this.#issuers.get(payload.iss);
        if (!issuer) throw refuse("unknown_issuer");
        if (!issuer.algorithms.includes(header.alg)) throw refuse("algorithm");
        if (typeName(header.typ) !== issuer.type || (kind && kind !== issuer.accepts)) throw refuse("type");
        await this.#signature(token, issuer);
        this.#times(payload);
        const audiences = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
        if (!audiences.includes(issuer.audience)) throw refuse("audience");
        const clientId = issuer.accepts === "id_token"
            ? idTokenClient(payload, issuer, { nonce })
            : accessTokenClient(payload, issuer, { proofChecked });
        return {
            claims: payload,
            issuer: issuer.issuer,
            subject: issuer.subject(payload),
            clientId,
            scope: scopeOf(payload, issuer),
        };
    }

    async #signature(token, issuer) {
        try {
            await compactVerify(token, (header, jws) => keyFor(issuer, header, jws), { algorithms: issuer.algorithms });
        } catch (cause) {
            throw cause instanceof OAuthError ? cause : refuse("signature", cause);
        }
    }

    #times({ exp, nbf }) {
        const now = this.#clock();
        if (!Number.isFinite(exp) || exp + this.#skew <= now) throw refuse("expired");
        if (nbf !== undefined && (!Number.isFinite(nbf) || nbf - this.#skew > now)) throw refuse("not_yet_valid");
    }
}
