import { OAuthError } from "./error.js";

const number = (time) => Math.floor(Date.parse(time) / 1000);

/**
 * Way 2: what the login server answers to a service that asks about a token
 * (RFC 7662). audience is the service that asks, which the caller has
 * authenticated; a token for another one is not active to it.
 */
export async function introspect(tokens, token, { audience }) {
    try {
        const claims = await tokens.verify(token, { audience });
        return {
            active: true,
            token_type: "Bearer",
            iss: claims.iss,
            sub: claims.sub,
            aud: claims.aud,
            exp: number(claims.exp),
            iat: number(claims.iat),
            jti: claims.jti,
            client_id: claims.client_id,
            ...(claims.scope && { scope: claims.scope }),
        };
    } catch (error) {
        if (error instanceof OAuthError && error.code === "invalid_token") return { active: false };
        throw error;
    }
}
