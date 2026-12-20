using System.Text.Json.Nodes;

namespace Cb2.OAuth;

/// <summary>
/// A token before it is made, for a change to alter. What it cannot alter is who makes the token, for whom it is, and
/// that it ends with the old one.
/// </summary>
public sealed class Draft
{
    internal Draft(bool isJwt, string audience, string subject, string clientId)
    {
        IsJwt = isJwt;
        Audience = audience;
        Subject = subject;
        ClientId = clientId;
    }

    /// <summary>Whether it becomes a JWT, and not a cb2 token.</summary>
    public bool IsJwt { get; }

    /// <summary>The service or partner it is for.</summary>
    public string Audience { get; }

    /// <summary>The user.</summary>
    public string Subject { get; set; }

    /// <summary>The client the token is given to.</summary>
    public string ClientId { get; set; }

    /// <summary>What it allows.</summary>
    public IList<string> Scope { get; set; } = [];

    /// <summary>How long it lives, or null for the usual.</summary>
    public TimeSpan? Lifetime { get; set; }

    /// <summary>Claims of your own.</summary>
    public JsonObject Claims { get; init; } = [];

    internal string ScopeText => string.Join(' ', ScopeNames.Of(string.Join(' ', Scope)));

    /// <summary>Runs every change there is, each with a copy of the old claims.</summary>
    internal async Task<Draft> ChangedAsync(JsonObject old, params Func<Draft, JsonObject, Task>?[] changes)
    {
        foreach (var change in changes.OfType<Func<Draft, JsonObject, Task>>())
            await change(this, old.DeepClone().AsObject()).ConfigureAwait(false);
        if (string.IsNullOrEmpty(Subject)) throw new ArgumentException("A token needs a subject.");
        var taken = Claims.Select(claim => claim.Key).FirstOrDefault(AccessTokens.Own.Contains);
        return taken is null ? this : throw new ArgumentException($"{taken} is not a claim of your own.");
    }

    internal Grant ToGrant()
    {
        var grant = new Grant(Subject, ClientId, Audience) { Scope = ScopeText, Claims = Claims };
        return Lifetime is { } lifetime ? grant with { Lifetime = lifetime } : grant;
    }
}
