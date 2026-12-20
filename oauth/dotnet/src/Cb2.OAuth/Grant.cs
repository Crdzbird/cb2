using System.Text.Json.Nodes;

namespace Cb2.OAuth;

/// <summary>What a new access token is to say.</summary>
/// <param name="Subject">The user.</param>
/// <param name="ClientId">The client the token is given to.</param>
/// <param name="Audience">The one service it is for.</param>
public sealed record Grant(string Subject, string ClientId, string Audience)
{
    /// <summary>What the token allows, names separated by one space.</summary>
    public string? Scope { get; init; }

    /// <summary>How long the token lives.</summary>
    public TimeSpan Lifetime { get; init; } = TimeSpan.FromMinutes(15);

    /// <summary>A time the token may not outlive.</summary>
    public DateTimeOffset? NotAfter { get; init; }

    /// <summary>The kcb2 text of the key the token is tied to, see docs/SENDER_CONSTRAINT.md.</summary>
    public string? Confirmation { get; init; }

    /// <summary>Claims of your own.</summary>
    public JsonObject? Claims { get; init; }
}
