using System.Text.Json.Nodes;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Cb2.OAuth;

/// <summary>Way 3: swaps a cb2 access token for a short JWT that an outside service understands.</summary>
public sealed class HandOut
{
    private static readonly TimeSpan Usual = TimeSpan.FromMinutes(5);
    private static readonly JsonWebTokenHandler Handler = new() { SetDefaultTimesOnTokenCreation = false };

    private readonly AccessTokens _tokens;
    private readonly string[] _accepts;
    private readonly string _issuer;
    private readonly SigningCredentials _signing;
    private readonly IReadOnlyDictionary<string, Service> _services;
    private readonly string[] _copy;
    private readonly TimeProvider _time;

    /// <summary>A hand-out. Its JWTs live five minutes unless the service says otherwise.</summary>
    /// <param name="tokens">Opens the cb2 tokens.</param>
    /// <param name="accepts">The audiences whose tokens may be swapped.</param>
    /// <param name="issuer">Your issuer, as the outside service knows it.</param>
    /// <param name="signing">A private key with a key id, and the algorithm of a key pair.</param>
    /// <param name="services">The outside services, by name.</param>
    /// <param name="copy">The names of claims to take along.</param>
    /// <param name="time">The clock, for tests.</param>
    public HandOut(
        AccessTokens tokens,
        IReadOnlyCollection<string> accepts,
        string issuer,
        SigningCredentials signing,
        IReadOnlyDictionary<string, Service> services,
        IReadOnlyCollection<string>? copy = null,
        TimeProvider? time = null)
    {
        ArgumentNullException.ThrowIfNull(tokens);
        ArgumentException.ThrowIfNullOrEmpty(issuer);
        ArgumentNullException.ThrowIfNull(signing);
        if (accepts is not { Count: > 0 })
            throw new ArgumentException("Name the audiences whose tokens may be swapped.", nameof(accepts));
        if (string.IsNullOrEmpty(signing.Key.KeyId) || signing.Key is not AsymmetricSecurityKey and not JsonWebKey { HasPrivateKey: true, Kty: not "oct" })
            throw new ArgumentException("Signing needs the private key of a key pair, with a key id.", nameof(signing));
        _tokens = tokens;
        _accepts = [.. accepts];
        _issuer = issuer;
        _signing = signing;
        _services = Service.Required(services);
        _copy = [.. copy ?? []];
        _time = time ?? TimeProvider.System;
    }

    /// <summary>Swaps a cb2 access token.</summary>
    /// <param name="token">The token.</param>
    /// <param name="audience">The outside service.</param>
    /// <param name="scope">Fewer scopes than the token has, separated by one space, or null for all.</param>
    /// <param name="rules">The proof of a token tied to a client.</param>
    /// <param name="cancellation">Stops fetching keys.</param>
    /// <returns>The JWT.</returns>
    /// <exception cref="OAuthException">It is refused.</exception>
    public Task<Issued> ExchangeAsync(
        string token, string? audience, string? scope = null, Rules? rules = null, CancellationToken cancellation = default) =>
        SwapAsync(token, audience, new CallOptions { Scope = scope, Rules = rules }, cancellation);

    /// <summary>Alters every JWT before it is made.</summary>
    internal Func<Draft, JsonObject, Task>? Alter { get; init; }

    internal async Task<Issued> SwapAsync(
        string token, string? audience, CallOptions options, CancellationToken cancellation)
    {
        var service = Service.In(_services, audience);
        var old = await _tokens.VerifyAnyAsync(token, _accepts, options.Rules, cancellation).ConfigureAwait(false);
        var has = ScopeNames.Of(old.Fields.Text("scope"));
        var draft = new Draft(true, audience!, old.Subject!, old.Fields.Text("client_id")!)
        {
            Scope = ScopeNames.Of(ScopeNames.Narrow(has, options.Scope, service.Scopes)),
            Lifetime = service.Lifetime,
        };
        foreach (var name in _copy.Where(old.Fields.ContainsKey)) draft.Claims[name] = old[name]?.DeepClone();
        await draft.ChangedAsync(old.Fields, Alter, options.Alter).ConfigureAwait(false);
        var now = DateTimeOffset.FromUnixTimeSeconds(_time.GetUtcNow().ToUnixTimeSeconds());
        var end = now + (draft.Lifetime ?? Usual);
        if (old.ExpiresAt < end) end = old.ExpiresAt.Value;
        if (end <= now) throw OAuthException.Token("expired");
        var names = draft.ScopeText;
        var claims = draft.Claims;
        claims["iss"] = _issuer;
        claims["sub"] = draft.Subject;
        claims["aud"] = audience;
        claims["exp"] = end.ToUnixTimeSeconds();
        claims["iat"] = now.ToUnixTimeSeconds();
        claims["jti"] = Guid.NewGuid().ToString();
        claims["client_id"] = draft.ClientId;
        if (names.Length > 0) claims["scope"] = names;
        var header = new Dictionary<string, object> { ["typ"] = "at+jwt" };
        return new(Handler.CreateToken(claims.ToJsonString(), _signing, header), end - now, names);
    }
}
