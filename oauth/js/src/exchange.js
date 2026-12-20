import { narrowScope } from "./scope.js";
import { pick, services } from "./services.js";

/** Way 1: swaps the JWT of a login provider for a cb2 access token of your own. */
export class Exchange {
    #jwts;
    #tokens;
    #services;
    #copy;

    /** jwts is a JwtVerifier, tokens an AccessTokens that issues, audiences the services tokens may be for, copy the names of claims to take along. */
    constructor({ jwts, tokens, audiences, copy = [] }) {
        this.#jwts = jwts;
        this.#tokens = tokens;
        this.#services = services(audiences);
        this.#copy = copy;
    }

    /** The new token, its lifetime in seconds and its scope; checks are the options of JwtVerifier.verify. Throws an OAuthError. */
    async exchange(jwt, { audience, scope, ...checks } = {}) {
        const service = this.#services.get(audience);
        const from = await this.#jwts.verify(jwt, checks);
        const { jti } = from.claims;
        return this.#tokens.issue({
            subject: from.subject,
            clientId: from.clientId,
            audience,
            scope: narrowScope(from.scope, scope, service.scopes).join(" "),
            lifetime: service.lifetime,
            notAfter: from.claims.exp,
            claims: {
                ...pick(from.claims, this.#copy),
                origin: { iss: from.issuer, ...(typeof jti === "string" && { jti }) },
            },
        });
    }
}
