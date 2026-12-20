using System.Text.Json.Nodes;

namespace Cb2.OAuth;

/// <summary>Way 2: what the login server answers to a service that asks about a token (RFC 7662).</summary>
public static class Introspection
{
    private static readonly string[] AsTheyAre = ["iss", "sub", "aud", "jti", "client_id", "scope"];

    /// <summary>The answer about a token.</summary>
    /// <param name="tokens">Opens it.</param>
    /// <param name="token">The token.</param>
    /// <param name="audience">
    /// The service that asks, which you have authenticated; a token for another one is not active to it.
    /// </param>
    /// <param name="cancellation">Stops fetching keys.</param>
    /// <returns>The JSON answer.</returns>
    /// <exception cref="OAuthException">The keys cannot be fetched.</exception>
    public static async Task<JsonObject> AnswerAsync(
        AccessTokens tokens, string token, string audience, CancellationToken cancellation = default)
    {
        ArgumentNullException.ThrowIfNull(tokens);
        try
        {
            var claims = await tokens.VerifyAsync(token, audience, cancellation: cancellation).ConfigureAwait(false);
            var answer = new JsonObject { ["active"] = true, ["token_type"] = "Bearer" };
            foreach (var name in AsTheyAre.Where(claims.Fields.ContainsKey)) answer[name] = claims[name]?.DeepClone();
            answer["exp"] = claims.ExpiresAt?.ToUnixTimeSeconds();
            answer["iat"] = claims.IssuedAt?.ToUnixTimeSeconds();
            return answer;
        }
        catch (OAuthException refusal) when (refusal.Code == "invalid_token")
        {
            return new JsonObject { ["active"] = false };
        }
    }
}
