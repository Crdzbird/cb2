using System.Text.Json.Nodes;

namespace Cb2.OAuth;

/// <summary>Which tokens of a provider are taken.</summary>
public enum JwtKind
{
    /// <summary>Its access tokens, made for your service.</summary>
    AccessToken,

    /// <summary>Its ID tokens, made for your client, to sign in.</summary>
    IdToken,
}

/// <summary>A login provider whose tokens are accepted.</summary>
public sealed record JwtIssuer
{
    /// <summary>Its exact <c>iss</c>.</summary>
    public required string Issuer { get; init; }

    /// <summary>What it writes into <c>aud</c>: the name of your service, or for ID tokens the id of your client.</summary>
    public required string Audience { get; init; }

    /// <summary>The signatures accepted, such as RS256. The token never chooses.</summary>
    public required IReadOnlyCollection<string> Algorithms { get; init; }

    /// <summary>The address of its JSON Web Key Set.</summary>
    public Uri? KeysAt { get; init; }

    /// <summary>The JSON Web Key Set itself, in place of an address.</summary>
    public string? KeySet { get; init; }

    /// <summary>Which of its tokens are taken.</summary>
    public JwtKind Accepts { get; init; }

    /// <summary>The <c>typ</c> of its tokens: <c>at+jwt</c> when null, and <c>JWT</c> for ID tokens.</summary>
    public string? Type { get; init; }

    /// <summary>
    /// Makes the subject of your token out of the claims. Required with more than one issuer, so that no user of one is
    /// taken for a user of another.
    /// </summary>
    public Func<JsonObject, string>? Subject { get; init; }

    /// <summary>For ID tokens: other clients of yours that may stand in <c>azp</c>, such as a phone app.</summary>
    public IReadOnlyCollection<string> Clients { get; init; } = [];

    /// <summary>For ID tokens: the scopes a user who signed in gets. None when null.</summary>
    public Func<JsonObject, IEnumerable<string>>? Scopes { get; init; }
}
