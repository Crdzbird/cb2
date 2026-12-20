using System.Text.Json.Nodes;

namespace Cb2.OAuth;

/// <summary>What a JWT that passed every check says.</summary>
/// <param name="Claims">All its claims.</param>
/// <param name="Issuer">The provider.</param>
/// <param name="Subject">The user, as your mapping names them.</param>
/// <param name="ClientId">The client it was given to.</param>
/// <param name="Scope">Its scopes, or those a user who signed in gets.</param>
public sealed record VerifiedJwt(
    JsonObject Claims, string Issuer, string Subject, string ClientId, IReadOnlyList<string> Scope);
