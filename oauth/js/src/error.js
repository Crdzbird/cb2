/**
 * A refusal. code is the OAuth error to answer with (invalid_token,
 * invalid_scope, invalid_target, invalid_request, invalid_grant,
 * insufficient_scope or temporarily_unavailable); reason says which check
 * failed, for the log and not for the client.
 */
export class OAuthError extends Error {
    constructor(code, reason, options) {
        super(`${code}: ${reason}`, options);
        this.name = "OAuthError";
        this.code = code;
        this.reason = reason;
    }
}
