import { SignJWT } from "jose";
import { narrowScope, scopeNames } from "./scope.js";
import { pick, services } from "./services.js";

/** Way 3: swaps a cb2 access token for a short JWT that an outside service understands. */
export class HandOut {
    #tokens;
    #accepts;
    #sign;
    #services;
    #copy;
    #lifetime;
    #clock;

    /**
     * tokens is an AccessTokens, accepts the audiences whose tokens may be
     * swapped, signing { issuer, key, algorithm, keyId } for the JWT,
     * audiences the outside services, copy the names of claims to take along.
     */
    constructor({ tokens, accepts, signing, audiences, copy = [], lifetime = 300, clock = () => Math.floor(Date.now() / 1000) }) {
        if (!accepts?.length) throw new TypeError("name the audiences whose tokens may be swapped");
        if (!signing?.issuer || !signing.keyId || !signing.key || !signing.algorithm || signing.algorithm.startsWith("HS"))
            throw new TypeError("signing needs issuer, key, keyId and the algorithm of a key pair");
        this.#tokens = tokens;
        this.#accepts = accepts;
        this.#sign = signing;
        this.#services = services(audiences);
        this.#copy = copy;
        this.#lifetime = lifetime;
        this.#clock = clock;
    }

    /** The JWT, its lifetime in seconds and its scope. rules carries the proof of a token tied to a client. */
    async exchange(token, { audience, scope, rules } = {}) {
        const service = this.#services.get(audience);
        const from = await this.#tokens.verify(token, { audience: this.#accepts, rules });
        const now = this.#clock();
        const end = Math.min(now + (service.lifetime ?? this.#lifetime), Math.floor(Date.parse(from.exp) / 1000));
        const names = narrowScope(scopeNames(from.scope), scope, service.scopes);
        const jwt = await new SignJWT({
            ...pick(from, this.#copy),
            iss: this.#sign.issuer,
            sub: from.sub,
            aud: audience,
            exp: end,
            iat: now,
            jti: crypto.randomUUID(),
            client_id: from.client_id,
            ...(names.length && { scope: names.join(" ") }),
        }).setProtectedHeader({ alg: this.#sign.algorithm, typ: "at+jwt", kid: this.#sign.keyId }).sign(this.#sign.key);
        return { token: jwt, expiresIn: end - now, scope: names.join(" ") };
    }
}
