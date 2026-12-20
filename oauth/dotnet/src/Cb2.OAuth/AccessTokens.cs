using System.Text;

namespace Cb2.OAuth;

/// <summary>Issues and checks OAuth access tokens in the cb2 format. Safe to share between threads.</summary>
public sealed class AccessTokens
{
    internal static readonly HashSet<string> Own =
        ["iss", "sub", "aud", "exp", "nbf", "iat", "jti", "cnf", "client_id", "scope"];

    private static readonly HashSet<string> Mistakes = ["argument", "rules_incomplete", "internal"];

    /// <summary>Keeps access tokens apart from other cb2 tokens made with the same key.</summary>
    private static readonly byte[] Bound = Encoding.UTF8.GetBytes("cb2-oauth access token");

    private readonly string _issuer;
    private readonly AccessKeys _keys;
    private readonly TimeProvider _time;

    /// <summary>Access tokens of one issuer.</summary>
    /// <param name="issuer">Your issuer.</param>
    /// <param name="keys">The keys.</param>
    /// <param name="time">The clock, for tests.</param>
    public AccessTokens(string issuer, AccessKeys keys, TimeProvider? time = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(issuer);
        ArgumentNullException.ThrowIfNull(keys);
        _issuer = issuer;
        _keys = keys;
        _time = time ?? TimeProvider.System;
    }

    /// <summary>Makes an access token.</summary>
    /// <param name="grant">What it says.</param>
    /// <returns>The token.</returns>
    /// <exception cref="OAuthException">It would have ended already.</exception>
    public Issued Issue(Grant grant)
    {
        ArgumentNullException.ThrowIfNull(grant);
        var now = DateTimeOffset.FromUnixTimeSeconds(_time.GetUtcNow().ToUnixTimeSeconds());
        var end = now + grant.Lifetime;
        if (grant.NotAfter is { } limit && limit < end) end = DateTimeOffset.FromUnixTimeSeconds(limit.ToUnixTimeSeconds());
        if (end <= now) throw OAuthException.Token("expired");
        var scope = string.Join(' ', ScopeNames.Of(grant.Scope));
        var claims = new Claims
        {
            Issuer = _issuer,
            Subject = grant.Subject,
            Audience = grant.Audience,
            ExpiresAt = end,
            IssuedAt = now,
            Id = Guid.NewGuid().ToString(),
            Confirmation = grant.Confirmation,
        };
        claims["client_id"] = grant.ClientId;
        if (scope.Length > 0) claims["scope"] = scope;
        foreach (var (name, value) in grant.Claims ?? [])
        {
            if (Own.Contains(name)) throw new ArgumentException($"{name} is not a claim of your own.", nameof(grant));
            claims[name] = value?.DeepClone();
        }
        return new(_keys.Make(claims, Bound), end - now, scope);
    }

    /// <summary>Opens an access token made for a service.</summary>
    /// <param name="token">The token.</param>
    /// <param name="audience">The service that checks.</param>
    /// <param name="scope">The scopes the token has to have, separated by one space, or null.</param>
    /// <param name="rules">
    /// The proof, request and replay check of a token tied to a client, and other rules; issuer, audience and time are
    /// set here.
    /// </param>
    /// <param name="cancellation">Stops fetching keys.</param>
    /// <returns>Its claims.</returns>
    /// <exception cref="OAuthException">It is refused.</exception>
    public async Task<Claims> VerifyAsync(
        string token, string audience, string? scope = null, Rules? rules = null, CancellationToken cancellation = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(audience);
        var expected = (rules ?? new Rules()) with { Audience = audience, AllowAnyAudience = false };
        var claims = await OpenAsync(token, expected, cancellation).ConfigureAwait(false);
        var missing = ScopeNames.Of(scope).Except(ScopeNames.Of(claims.Fields.Text("scope")));
        return missing.Any() ? throw new OAuthException("insufficient_scope", "scope") : claims;
    }

    /// <summary>Opens a token made for any of several audiences.</summary>
    internal async Task<Claims> VerifyAnyAsync(
        string token, IReadOnlyCollection<string> audiences, Rules? rules, CancellationToken cancellation)
    {
        var expected = (rules ?? new Rules()) with { Audience = null, AllowAnyAudience = true };
        var claims = await OpenAsync(token, expected, cancellation).ConfigureAwait(false);
        return audiences.Contains(claims.Audience) ? claims : throw OAuthException.Token("audience_mismatch");
    }

    private async Task<Claims> OpenAsync(string token, Rules rules, CancellationToken cancellation)
    {
        var open = await KeyAsync(token, cancellation).ConfigureAwait(false);
        try
        {
            return open(token, rules with { Issuer = _issuer, AllowAnyIssuer = false, Now = _time.GetUtcNow() }, Bound);
        }
        catch (Cb2Exception cause) when (!Mistakes.Contains(cause.CodeName))
        {
            throw OAuthException.Token(cause.CodeName, cause);
        }
    }

    private async Task<AccessKeys.Opener> KeyAsync(string token, CancellationToken cancellation)
    {
        var id = Peek(token);
        var key = id is null ? null : await _keys.FindAsync(id, cancellation).ConfigureAwait(false);
        return key ?? throw OAuthException.Token("invalid");
    }

    private static string? Peek(string token)
    {
        try
        {
            return token is null ? null : Token.PeekKeyId(token);
        }
        catch (Cb2Exception cause)
        {
            throw OAuthException.Token("invalid", cause);
        }
    }
}
