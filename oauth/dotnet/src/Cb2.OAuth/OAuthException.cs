namespace Cb2.OAuth;

/// <summary>A refusal: the code is for the answer, the reason for your log.</summary>
public sealed class OAuthException : Exception
{
    internal OAuthException(string code, string reason, Exception? innerException = null)
        : base($"{code}: {reason}", innerException)
    {
        Code = code;
        Reason = reason;
    }

    /// <summary>
    /// The OAuth error to answer with: invalid_token, invalid_scope, invalid_target, invalid_request,
    /// insufficient_scope or temporarily_unavailable.
    /// </summary>
    public string Code { get; }

    /// <summary>Which check failed, as docs/OAUTH.md lists them; for the log and not for the client.</summary>
    public string Reason { get; }

    internal static OAuthException Token(string reason, Exception? cause = null) => new("invalid_token", reason, cause);
}
