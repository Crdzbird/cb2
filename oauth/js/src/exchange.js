import { changed } from "./draft.js";
import { narrowScope } from "./scope.js";
import { pick, services } from "./services.js";

/** Way 1: swaps the JWT of a login provider for a cb2 access token of your own. */
export class Exchange {
    #jwts;
    #tokens;
    #services;
    #copy;
    #change;

    /**
     * jwts is a JwtVerifier, tokens an AccessTokens that issues, audiences
     * the services tokens may be for, copy the names of claims to take along.
     * change(draft, claims) may change a token before it is made; see Bridge.
     */
    constructor({ jwts, tokens, audiences, copy = [], change }) {
        this.#jwts = jwts;
        this.#tokens = tokens;
        this.#services = services(audiences);
        this.#copy = copy;
        this.#change = change;
    }

    /** The new token, its lifetime in seconds and its scope; checks are the options of JwtVerifier.verify. Throws an OAuthError. */
    async exchange(jwt, { audience, scope, change, ...checks } = {}) {
        const service = this.#services.get(audience);
        const from = await this.#jwts.verify(jwt, checks);
        const { jti } = from.claims;
        const draft = await changed({
            kind: "cb2",
            audience,
            subject: from.subject,
            clientId: from.clientId,
            scope: narrowScope(from.scope, scope, service.scopes),
            lifetime: service.lifetime,
            claims: pick(from.claims, this.#copy),
        }, from.claims, [this.#change, change]);
        return this.#tokens.issue({
            ...draft,
            audience,
            scope: draft.scope.join(" "),
            notAfter: from.claims.exp,
            claims: {
                ...draft.claims,
                origin: { iss: from.issuer, ...(typeof jti === "string" && { jti }) },
            },
        });
    }
}
