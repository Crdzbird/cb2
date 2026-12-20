import { SignJWT } from "jose";
import { changed } from "./draft.js";
import { OAuthError } from "./error.js";
import { narrowScope, scopeNames } from "./scope.js";
import { pick, services } from "./services.js";

const OWN = ["iss", "sub", "aud", "exp", "nbf", "iat", "jti", "cnf", "client_id", "scope"];

/** Way 3: swaps a cb2 access token for a short JWT that an outside service understands. */
export class HandOut {
    #tokens;
    #accepts;
    #sign;
    #services;
    #copy;
    #change;
    #lifetime;
    #clock;

    /**
     * tokens is an AccessTokens, accepts the audiences whose tokens may be
     * swapped, signing { issuer, key, algorithm, keyId } for the JWT,
     * audiences the outside services, copy the names of claims to take along.
     * change(draft, claims) may change a JWT before it is made; see Bridge.
     */
    constructor({ tokens, accepts, signing, audiences, copy = [], change, lifetime = 300, clock = () => Math.floor(Date.now() / 1000) }) {
        if (!accepts?.length) throw new TypeError("name the audiences whose tokens may be swapped");
        if (!signing?.issuer || !signing.keyId || !signing.key || !signing.algorithm || signing.algorithm.startsWith("HS"))
            throw new TypeError("signing needs issuer, key, keyId and the algorithm of a key pair");
        this.#tokens = tokens;
        this.#accepts = accepts;
        this.#sign = signing;
        this.#services = services(audiences);
        this.#copy = copy;
        this.#change = change;
        this.#lifetime = lifetime;
        this.#clock = clock;
    }

    /** The JWT, its lifetime in seconds and its scope. rules carries the proof of a token tied to a client. */
    async exchange(token, { audience, scope, change, rules } = {}) {
        const service = this.#services.get(audience);
        const from = await this.#tokens.verify(token, { audience: this.#accepts, rules });
        const draft = await changed({
            kind: "jwt",
            audience,
            subject: from.sub,
            clientId: from.client_id,
            scope: narrowScope(scopeNames(from.scope), scope, service.scopes),
            lifetime: service.lifetime ?? this.#lifetime,
            claims: pick(from, this.#copy),
        }, from, [this.#change, change]);
        const taken = Object.keys(draft.claims).find((name) => OWN.includes(name));
        if (taken) throw new TypeError(`${taken} is not a claim of your own`);
        const now = this.#clock();
        const end = Math.min(now + draft.lifetime, Math.floor(Date.parse(from.exp) / 1000));
        if (end <= now) throw new OAuthError("invalid_token", "expired");
        const names = draft.scope;
        const jwt = await new SignJWT({
            ...draft.claims,
            iss: this.#sign.issuer,
            sub: draft.subject,
            aud: audience,
            exp: end,
            iat: now,
            jti: crypto.randomUUID(),
            client_id: draft.clientId,
            ...(names.length && { scope: names.join(" ") }),
        }).setProtectedHeader({ alg: this.#sign.algorithm, typ: "at+jwt", kid: this.#sign.keyId }).sign(this.#sign.key);
        return { token: jwt, expiresIn: end - now, scope: names.join(" ") };
    }
}
