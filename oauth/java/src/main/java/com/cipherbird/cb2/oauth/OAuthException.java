package com.cipherbird.cb2.oauth;

/** A refusal: the code is for the answer, the reason for your log. */
public final class OAuthException extends RuntimeException {
    private static final long serialVersionUID = 1L;

    /** The OAuth error. */
    private final String code;

    /** The check that failed. */
    private final String reason;

    OAuthException(String code, String reason, Throwable cause) {
        super(code + ": " + reason, cause);
        this.code = code;
        this.reason = reason;
    }

    static OAuthException token(String reason) {
        return new OAuthException("invalid_token", reason, null);
    }

    static OAuthException token(String reason, Throwable cause) {
        return new OAuthException("invalid_token", reason, cause);
    }

    static OAuthException request(String reason) {
        return new OAuthException("invalid_request", reason, null);
    }

    /**
     * The HTTP status that goes with the code when a service refuses a request.
     *
     * @return 401, 403 or 503, and 400 for the rest
     */
    public int status() {
        return switch (code) {
            case "invalid_token" -> 401;
            case "insufficient_scope" -> 403;
            case "temporarily_unavailable" -> 503;
            default -> 400;
        };
    }

    /**
     * The OAuth error to answer with.
     *
     * @return invalid_token, invalid_scope, invalid_target, invalid_request,
     *     insufficient_scope or temporarily_unavailable
     */
    public String code() {
        return code;
    }

    /**
     * Which check failed, for the log and not for the client.
     *
     * @return the reason, as docs/OAUTH.md lists them
     */
    public String reason() {
        return reason;
    }
}
