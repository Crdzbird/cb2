import { compactVerify, createLocalJWKSet, createRemoteJWKSet, decodeProtectedHeader } from "jose";
import { keyAddress } from "./address.js";
import { OAuthError } from "./error.js";
import { scopeNames } from "./scope.js";

const MAX_LENGTH = 16384;
const ALGORITHMS = new Set([
    "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512",
    "EdDSA", "Ed25519", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
]);
const ID_TOKEN_CLAIMS = ["nonce", "at_hash", "c_hash", "s_hash"];
const NO_KEY = new Set(["ERR_JWKS_NO_MATCHING_KEY", "ERR_JWKS_MULTIPLE_MATCHING_KEYS", "ERR_JOSE_NOT_SUPPORTED"]);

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
        const payload = JSON.parse(decoder.decode(Buffer.from(parts[1], "base64url")));
        if (isObject(payload) && header.crit === undefined) return { header, payload };
    } catch (cause) {
        throw refuse("malformed", cause);
    }
    throw refuse("malformed");
}

/** application/at+jwt and at+jwt are the same type. */
const typeName = (typ) => (isText(typ) ? typ.toLowerCase().replace(/^application\//, "") : "");

function prepared({ issuer, audience, algorithms, jwks, jwksUri, type = "at+jwt", subject }) {
    if (!isText(issuer) || !isText(audience)) throw new TypeError("an issuer needs its name and the audience of your service");
    if (!algorithms?.length || algorithms.some((name) => !ALGORITHMS.has(name)))
        throw new TypeError(`name the algorithms of ${issuer}: ${[...ALGORITHMS].join(", ")}`);
    if (!jwks === !jwksUri) throw new TypeError(`${issuer} needs either jwks or jwksUri`);
    const keys = jwks
        ? createLocalJWKSet(jwks)
        : createRemoteJWKSet(keyAddress(jwksUri), { cooldownDuration: 30_000, cacheMaxAge: 600_000, timeoutDuration: 5_000 });
    return { issuer, audience, algorithms, keys, type: typeName(type), subject };
}

/** The key of the issuer for a token. A list that cannot be fetched is no fault of the token. */
async function keyFor(issuer, header, jws) {
    try {
        return await issuer.keys(header, jws);
    } catch (cause) {
        throw NO_KEY.has(cause.code) ? refuse("signature", cause) : new OAuthError("temporarily_unavailable", "keys", { cause });
    }
}

/** Checks the access tokens of login providers, which are JWTs, in the order docs/OAUTH.md gives. */
export class JwtVerifier {
    #issuers;
    #clock;
    #skew;

    /** issuers are the providers trusted; with more than one, each needs subject, a function that makes its users distinct. */
    constructor({ issuers, clockSkew = 0, clock = () => Math.floor(Date.now() / 1000) }) {
        const list = issuers.map(prepared);
        this.#issuers = new Map(list.map((issuer) => [issuer.issuer, issuer]));
        if (this.#issuers.size !== list.length || !list.length) throw new TypeError("name each issuer once");
        if (list.length > 1 && list.some((issuer) => typeof issuer.subject !== "function"))
            throw new TypeError("with more than one issuer each needs subject, so that no user of one is taken for a user of another");
        this.#clock = clock;
        this.#skew = clockSkew;
    }

    /** The claims of the JWT with subject, clientId and scope read out. proofChecked: the proof of a token tied to a client was checked by the caller. */
    async verify(token, { proofChecked = false } = {}) {
        if (typeof token !== "string") throw refuse("malformed");
        if (token.length > MAX_LENGTH) throw refuse("too_large");
        const { header, payload } = unverified(token);
        const issuer = this.#issuers.get(payload.iss);
        if (!issuer) throw refuse("unknown_issuer");
        if (!issuer.algorithms.includes(header.alg)) throw refuse("algorithm");
        if (typeName(header.typ) !== issuer.type) throw refuse("type");
        await this.#signature(token, issuer);
        this.#times(payload);
        const audiences = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
        if (!audiences.includes(issuer.audience)) throw refuse("audience");
        if (issuer.type !== "at+jwt" && (payload.typ === "ID" || ID_TOKEN_CLAIMS.some((name) => name in payload))) throw refuse("id_token");
        const clientId = [payload.client_id, payload.azp, payload.cid].find(isText);
        if (!isText(payload.sub) || !clientId) throw refuse("missing_claim");
        if (payload.cnf !== undefined && !proofChecked) throw refuse("sender_constrained");
        const scope = payload.scope ?? payload.scp;
        return {
            claims: payload,
            issuer: issuer.issuer,
            subject: issuer.subject ? issuer.subject(payload) : payload.sub,
            clientId,
            scope: scopeNames(Array.isArray(scope) ? scope.filter(isText).join(" ") : isText(scope) ? scope : ""),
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
