import { OAuthError } from "./error.js";

const GRANT = "urn:ietf:params:oauth:grant-type:token-exchange";
const TYPE = "urn:ietf:params:oauth:token-type:";
const ONCE = ["grant_type", "subject_token", "subject_token_type", "audience", "resource", "scope", "requested_token_type"];

function parameters(form) {
    const all = new URLSearchParams(form);
    const wrong = all.has("actor_token") || ONCE.some((name) => all.getAll(name).length > 1) || (all.has("audience") && all.has("resource"));
    if (wrong || all.get("grant_type") !== GRANT || !all.get("subject_token")) throw new OAuthError("invalid_request", "parameters");
    return all;
}

/**
 * Ways 1 and 3 at a token endpoint (RFC 8693). form is the body of the
 * request or its parameters; what comes back is the status and the JSON of
 * the answer. The caller has authenticated the client before. With both an
 * exchange and a handOut, requested_token_type chooses.
 */
export async function tokenEndpoint(form, { exchange, handOut }) {
    try {
        const all = parameters(form);
        const toJwt = all.get("requested_token_type") === `${TYPE}jwt`;
        const way = toJwt ? handOut : exchange;
        const known = [`${TYPE}access_token`, ...(toJwt ? [] : [`${TYPE}jwt`])];
        const asked = all.get("requested_token_type") ?? `${TYPE}access_token`;
        if (!way || !known.includes(all.get("subject_token_type")) || (!toJwt && asked !== `${TYPE}access_token`))
            throw new OAuthError("invalid_request", "token_type");
        const made = await way.exchange(all.get("subject_token"), {
            audience: all.get("audience") ?? all.get("resource"),
            scope: all.get("scope") ?? undefined,
        });
        const body = {
            access_token: made.token,
            issued_token_type: asked,
            token_type: "Bearer",
            expires_in: made.expiresIn,
            ...(made.scope && { scope: made.scope }),
        };
        return { status: 200, body };
    } catch (error) {
        if (!(error instanceof OAuthError)) throw error;
        const code = error.code === "invalid_token" ? "invalid_grant" : error.code;
        return { status: code === "temporarily_unavailable" ? 503 : 400, body: { error: code }, refusal: error };
    }
}
