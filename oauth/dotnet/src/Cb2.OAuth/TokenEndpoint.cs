using System.Text.Json.Nodes;

namespace Cb2.OAuth;

/// <summary>An answer of <see cref="TokenEndpoint"/>.</summary>
/// <param name="Status">The HTTP status.</param>
/// <param name="Body">The JSON.</param>
/// <param name="Refusal">The refusal, for your log.</param>
public sealed record EndpointAnswer(int Status, JsonObject Body, OAuthException? Refusal = null);

/// <summary>Ways 1 and 3 at a token endpoint (RFC 8693). You authenticate the client before.</summary>
/// <param name="exchange">Way 1, or null.</param>
/// <param name="handOut">Way 3, or null. With both, requested_token_type chooses.</param>
public sealed class TokenEndpoint(Exchange? exchange, HandOut? handOut = null)
{
    private const string Type = "urn:ietf:params:oauth:token-type:";
    private const string Access = Type + "access_token";
    private const string Jwt = Type + "jwt";

    private static readonly Dictionary<string, JwtKind?> Kinds = new()
    {
        [Access] = JwtKind.AccessToken,
        [Type + "id_token"] = JwtKind.IdToken,
        [Jwt] = null,
    };

    /// <summary>Answers a request.</summary>
    /// <param name="form">The parameters of the request, each with every value it came with.</param>
    /// <param name="nonce">The nonce of the login an ID token is from, or null.</param>
    /// <param name="cancellation">Stops fetching keys.</param>
    /// <returns>The answer.</returns>
    public async Task<EndpointAnswer> AnswerAsync(
        IEnumerable<KeyValuePair<string, string>> form, string? nonce = null, CancellationToken cancellation = default)
    {
        ArgumentNullException.ThrowIfNull(form);
        try
        {
            var values = Parameters(form);
            var asked = values.GetValueOrDefault("requested_token_type", Access);
            var made = await SwapAsync(values, asked, nonce, cancellation).ConfigureAwait(false);
            var body = new JsonObject
            {
                ["access_token"] = made.Token,
                ["issued_token_type"] = asked,
                ["token_type"] = "Bearer",
                ["expires_in"] = (long)made.ExpiresIn.TotalSeconds,
            };
            if (made.Scope.Length > 0) body["scope"] = made.Scope;
            return new(200, body);
        }
        catch (OAuthException refusal)
        {
            var code = refusal.Code == "invalid_token" ? "invalid_grant" : refusal.Code;
            return new(code == "temporarily_unavailable" ? 503 : 400, new JsonObject { ["error"] = code }, refusal);
        }
    }

    private Task<Issued> SwapAsync(
        Dictionary<string, string> values, string asked, string? nonce, CancellationToken cancellation)
    {
        var given = values.GetValueOrDefault("subject_token_type", "");
        var token = values["subject_token"];
        var audience = values.GetValueOrDefault("audience") ?? values.GetValueOrDefault("resource");
        var scope = values.GetValueOrDefault("scope");
        if (asked == Jwt && given == Access && handOut is not null)
            return handOut.ExchangeAsync(token, audience, scope, cancellation: cancellation);
        if (asked == Access && exchange is not null && Kinds.TryGetValue(given, out var kind))
            return exchange.ExchangeAsync(token, audience, scope, new JwtChecks { Kind = kind, Nonce = nonce }, cancellation);
        throw new OAuthException("invalid_request", "token_type");
    }

    private static Dictionary<string, string> Parameters(IEnumerable<KeyValuePair<string, string>> form)
    {
        const string grant = "urn:ietf:params:oauth:grant-type:token-exchange";
        var values = new Dictionary<string, string>();
        var once = form.All(pair => values.TryAdd(pair.Key, pair.Value));
        var wrong = !once || values.ContainsKey("actor_token") || (values.ContainsKey("audience") && values.ContainsKey("resource"));
        return wrong || values.GetValueOrDefault("grant_type") != grant || string.IsNullOrEmpty(values.GetValueOrDefault("subject_token"))
            ? throw new OAuthException("invalid_request", "parameters")
            : values;
    }
}
