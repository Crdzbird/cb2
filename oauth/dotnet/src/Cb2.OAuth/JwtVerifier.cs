using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.IdentityModel.Tokens;

namespace Cb2.OAuth;

/// <summary>
/// Checks the tokens of login providers, which are JWTs, in the order docs/OAUTH.md gives. Safe to share between threads.
/// </summary>
public sealed class JwtVerifier
{
    private const int MaxLength = 16384;
    private const string AccessTokenType = "at+jwt";
    private static readonly UTF8Encoding Utf8 = new(false, true);
    private static readonly string[] IdTokenClaims = ["nonce", "at_hash", "c_hash", "s_hash"];
    private static readonly string[] ClientClaims = ["client_id", "azp", "appid", "cid"];
    private static readonly HashSet<string> Supported =
        ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512"];

    private readonly Dictionary<string, Provider> _providers = [];
    private readonly TimeProvider _time;

    /// <summary>A verifier for the providers you name.</summary>
    /// <param name="issuers">The providers; with more than one each needs a name of its own or a subject.</param>
    /// <param name="time">The clock, for tests.</param>
    public JwtVerifier(IReadOnlyCollection<JwtIssuer> issuers, TimeProvider? time = null)
    {
        ArgumentNullException.ThrowIfNull(issuers);
        _time = time ?? TimeProvider.System;
        if (issuers.Count == 0 || issuers.Select(issuer => issuer.Issuer).Distinct().Count() != issuers.Count)
            throw new ArgumentException("Name each issuer once.", nameof(issuers));
        var names = issuers.Select(issuer => issuer.Name).Where(name => !string.IsNullOrEmpty(name)).ToArray();
        var unsure = issuers.Count > 1 && issuers.Any(issuer => issuer.Subject is null && string.IsNullOrEmpty(issuer.Name));
        if (unsure || names.Distinct().Count() != names.Length)
        {
            throw new ArgumentException(
                "With more than one issuer each needs a Name of its own or Subject, so that no user of one is taken for another.",
                nameof(issuers));
        }
        foreach (var issuer in issuers) _providers[issuer.Issuer] = Prepare(issuer, _time);
    }

    private sealed record Provider(
        JwtIssuer Given, string Type, Func<string, CancellationToken, ValueTask<JsonWebKey?>> Find)
    {
        internal bool SignsIn => Given.Accepts == JwtKind.IdToken;
    }

    /// <summary>Checks a JWT.</summary>
    /// <param name="token">The JWT.</param>
    /// <param name="checks">What you know about it.</param>
    /// <param name="cancellation">Stops fetching keys.</param>
    /// <returns>What it says.</returns>
    /// <exception cref="OAuthException">It is refused, or the keys cannot be fetched.</exception>
    public async Task<VerifiedJwt> VerifyAsync(
        string token, JwtChecks? checks = null, CancellationToken cancellation = default)
    {
        checks ??= new JwtChecks();
        if (token?.Length > MaxLength) throw OAuthException.Token("too_large");
        var (header, claims) = Unverified(token);
        var provider = claims.Text("iss") is { } name ? _providers.GetValueOrDefault(name) : null;
        if (provider is null) throw OAuthException.Token("unknown_issuer");
        await RequireSignatureAsync(token!, header, provider, checks, cancellation).ConfigureAwait(false);
        RequireTimes(claims);
        if (!claims.Texts("aud").Contains(provider.Given.Audience)) throw OAuthException.Token("audience");
        var client = provider.SignsIn ? IdTokenClient(claims, provider, checks) : AccessTokenClient(claims, provider, checks);
        return new(claims, provider.Given.Issuer, Subject(provider.Given, claims), client,
            provider.SignsIn ? provider.Given.Scopes?.Invoke(claims).ToArray() ?? [] : Scope(claims));
    }

    private static string Subject(JwtIssuer given, JsonObject claims)
    {
        if (given.Subject is { } make) return make(claims);
        var own = claims.Text("sub")!;
        return string.IsNullOrEmpty(given.Name) ? own : $"{given.Name}|{own}";
    }

    private static Provider Prepare(JwtIssuer given, TimeProvider time)
    {
        if (string.IsNullOrEmpty(given.Issuer) || string.IsNullOrEmpty(given.Audience))
            throw new ArgumentException("An issuer needs its name and an audience.", nameof(given));
        if (given.Algorithms.Count == 0 || !Supported.IsSupersetOf(given.Algorithms))
            throw new ArgumentException($"Name the algorithms of {given.Issuer}: {string.Join(", ", Supported)}.", nameof(given));
        if ((given.KeysAt is null) == (given.KeySet is null))
            throw new ArgumentException($"{given.Issuer} needs either KeysAt or KeySet.", nameof(given));
        var signsIn = given.Accepts == JwtKind.IdToken;
        if (!signsIn && (given.Clients.Count > 0 || given.Scopes is not null))
            throw new ArgumentException("Clients and Scopes are for an issuer of ID tokens.", nameof(given));
        return new(given, TypeName(given.Type ?? (signsIn ? "JWT" : AccessTokenType)), Finder(given, time));
    }

    private static Func<string, CancellationToken, ValueTask<JsonWebKey?>> Finder(JwtIssuer given, TimeProvider time)
    {
        if (given.KeysAt is { } address)
            return new RemoteKeys<JsonWebKey>(address, entries => JwtKeys.Read(entries, given.Issuer), time).FindAsync;
        var keys = JwtKeys.Read((JsonArray)Json.Parse(given.KeySet!)["keys"]!, given.Issuer);
        return (id, _) => ValueTask.FromResult(keys.GetValueOrDefault(id));
    }

    /// <summary>Header and claims, read before the signature is checked only to find out whose key to use.</summary>
    private static (JsonObject Header, JsonObject Claims) Unverified(string? token)
    {
        var parts = token?.Split('.') ?? [];
        if (parts.Length != 3) throw OAuthException.Token("malformed");
        try
        {
            var header = Decode(parts[0]);
            var claims = Decode(parts[1]);
            return header.ContainsKey("crit") ? throw OAuthException.Token("malformed") : (header, claims);
        }
        catch (Exception cause) when (cause is FormatException or JsonException or ArgumentException)
        {
            throw OAuthException.Token("malformed", cause);
        }
    }

    /// <summary>Reading the count makes the parser refuse an object with two members of one name.</summary>
    private static JsonObject Decode(string part)
    {
        var members = Json.Parse(Utf8.GetString(Base64UrlEncoder.DecodeBytes(part)));
        _ = members.Count;
        return members;
    }

    /// <summary><c>application/at+jwt</c> and <c>at+jwt</c> are the same type.</summary>
    private static string TypeName(string? typ)
    {
        const string prefix = "application/";
        var name = (typ ?? "").ToLowerInvariant();
        return name.StartsWith(prefix, StringComparison.Ordinal) ? name[prefix.Length..] : name;
    }

    private static async Task RequireSignatureAsync(
        string token, JsonObject header, Provider provider, JwtChecks checks, CancellationToken cancellation)
    {
        if (header.Text("alg") is not { } algorithm || !provider.Given.Algorithms.Contains(algorithm))
            throw OAuthException.Token("algorithm");
        if (TypeName(header.Text("typ")) != provider.Type || (checks.Kind is { } kind && kind != provider.Given.Accepts))
            throw OAuthException.Token("type");
        var key = header.Text("kid") is { } id ? await provider.Find(id, cancellation).ConfigureAwait(false) : null;
        if (key is null || !await JwtKeys.SignedAsync(token, key, algorithm).ConfigureAwait(false))
            throw OAuthException.Token("signature");
    }

    private void RequireTimes(JsonObject claims)
    {
        var now = _time.GetUtcNow().ToUnixTimeSeconds();
        if (!(claims.Time("exp") > now)) throw OAuthException.Token("expired");
        if (claims.ContainsKey("nbf") && !(claims.Time("nbf") <= now)) throw OAuthException.Token("not_yet_valid");
    }

    private static string AccessTokenClient(JsonObject claims, Provider provider, JwtChecks checks)
    {
        var marked = claims.Text("typ") == "ID" || IdTokenClaims.Any(claims.ContainsKey);
        if (marked && provider.Type != AccessTokenType) throw OAuthException.Token("id_token");
        var client = ClientClaims.Select(name => claims.Text(name)).FirstOrDefault(text => text is not null);
        if (client is null || claims.Text("sub") is null) throw OAuthException.Token("missing_claim");
        return claims.ContainsKey("cnf") && !checks.ProofChecked ? throw OAuthException.Token("sender_constrained") : client;
    }

    private static string IdTokenClient(JsonObject claims, Provider provider, JwtChecks checks)
    {
        var azp = claims.Text("azp");
        var mine = azp is not null && (azp == provider.Given.Audience || provider.Given.Clients.Contains(azp));
        if (claims.ContainsKey("azp") ? !mine : claims.Texts("aud").Length > 1) throw OAuthException.Token("client");
        if (claims.ContainsKey("scope") || claims.ContainsKey("scp") || claims.Text("typ") == "Bearer")
            throw OAuthException.Token("access_token");
        var sent = claims.ContainsKey("nonce") ? claims.Text("nonce") ?? "" : null;
        if (sent != checks.Nonce)
            throw OAuthException.Token("nonce");
        if (claims.Text("sub") is null) throw OAuthException.Token("missing_claim");
        return claims.ContainsKey("cnf") ? throw OAuthException.Token("sender_constrained") : azp ?? provider.Given.Audience;
    }

    private static string[] Scope(JsonObject claims) =>
        ScopeNames.Of(string.Join(' ', claims.Texts(claims["scope"] is null ? "scp" : "scope")));
}
