using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Cb2.OAuth;

/// <summary>The public keys of a provider.</summary>
internal static partial class JwtKeys
{
    private const string AnyTenant = "{tenantid}";
    private static readonly JsonWebTokenHandler Handler = new();

    /// <summary>The keys for signatures of this issuer in a JSON Web Key Set; one that cannot be read is left out.</summary>
    internal static Dictionary<string, JsonWebKey> Read(JsonArray entries, string issuer)
    {
        var all = new Dictionary<string, JsonWebKey>();
        foreach (var entry in entries.OfType<JsonObject>())
        {
            var signs = !entry.ContainsKey("use") || entry.Text("use") == "sig";
            if (!signs || entry.Text("kid") is not { } id || !IsFor(entry, issuer)) continue;
            try
            {
                all[id] = new JsonWebKey(entry.ToJsonString());
            }
            catch (ArgumentException)
            {
                all.Remove(id);
            }
        }
        return all;
    }

    /// <summary>
    /// Whether a key that says whose it is belongs to this issuer. <c>{tenantid}</c> stands for any tenant of Microsoft
    /// Entra.
    /// </summary>
    private static bool IsFor(JsonObject key, string issuer)
    {
        if (!key.ContainsKey("issuer")) return true;
        var owner = key.Text("issuer") ?? "";
        if (owner == issuer) return true;
        var at = owner.IndexOf(AnyTenant, StringComparison.Ordinal);
        if (at < 0) return false;
        var after = owner[(at + AnyTenant.Length)..];
        return issuer.Length >= at + after.Length
            && issuer.StartsWith(owner[..at], StringComparison.Ordinal)
            && issuer.EndsWith(after, StringComparison.Ordinal)
            && Tenant().IsMatch(issuer[at..^after.Length]);
    }

    /// <summary>Whether the signature of a token is right. Everything else is checked elsewhere.</summary>
    internal static async Task<bool> SignedAsync(string token, JsonWebKey key, string algorithm)
    {
        if (!string.IsNullOrEmpty(key.Alg) && key.Alg != algorithm) return false;
        var result = await Handler.ValidateTokenAsync(token, new TokenValidationParameters
        {
            IssuerSigningKey = key,
            TryAllIssuerSigningKeys = false,
            ValidAlgorithms = [algorithm],
            RequireSignedTokens = true,
            RequireExpirationTime = false,
            ValidateIssuer = false,
            ValidateAudience = false,
            ValidateLifetime = false,
        }).ConfigureAwait(false);
        return result.IsValid;
    }

    [GeneratedRegex(@"\A[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\z")]
    private static partial Regex Tenant();
}
