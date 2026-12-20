using System.Text.Json.Nodes;

namespace Cb2.OAuth;

/// <summary>Way 1: swaps the JWT of a login provider for a cb2 access token of your own.</summary>
public sealed class Exchange
{
    private readonly JwtVerifier _jwts;
    private readonly AccessTokens _tokens;
    private readonly IReadOnlyDictionary<string, Service> _services;
    private readonly string[] _copy;

    /// <summary>An exchange.</summary>
    /// <param name="jwts">Checks the JWTs.</param>
    /// <param name="tokens">Issues the cb2 tokens.</param>
    /// <param name="services">The services tokens may be for, by name; see <see cref="Service.Named"/>.</param>
    /// <param name="copy">The names of claims to take along.</param>
    public Exchange(
        JwtVerifier jwts, AccessTokens tokens, IReadOnlyDictionary<string, Service> services, params string[] copy)
    {
        ArgumentNullException.ThrowIfNull(jwts);
        ArgumentNullException.ThrowIfNull(tokens);
        _jwts = jwts;
        _tokens = tokens;
        _services = Service.Required(services);
        _copy = copy;
    }

    /// <summary>Swaps a JWT.</summary>
    /// <param name="jwt">The JWT.</param>
    /// <param name="audience">The service the new token is for.</param>
    /// <param name="scope">Fewer scopes than the JWT has, separated by one space, or null for all.</param>
    /// <param name="checks">What you know about the JWT.</param>
    /// <param name="cancellation">Stops fetching keys.</param>
    /// <returns>The new token.</returns>
    /// <exception cref="OAuthException">It is refused.</exception>
    public async Task<Issued> ExchangeAsync(
        string jwt, string? audience, string? scope = null, JwtChecks? checks = null, CancellationToken cancellation = default)
    {
        var service = Service.In(_services, audience);
        var old = await _jwts.VerifyAsync(jwt, checks, cancellation).ConfigureAwait(false);
        var claims = new JsonObject();
        foreach (var name in _copy.Where(old.Claims.ContainsKey)) claims[name] = old.Claims[name]?.DeepClone();
        var origin = new JsonObject { ["iss"] = old.Issuer };
        if (old.Claims.Text("jti") is { } id) origin["jti"] = id;
        claims["origin"] = origin;
        var grant = new Grant(old.Subject, old.ClientId, audience!)
        {
            Scope = ScopeNames.Narrow(old.Scope, scope, service.Scopes),
            NotAfter = DateTimeOffset.FromUnixTimeSeconds((long)Math.Min(old.Claims.Time("exp")!.Value, Never)),
            Claims = claims,
        };
        return _tokens.Issue(service.Lifetime is { } lifetime ? grant with { Lifetime = lifetime } : grant);
    }

    /// <summary>The last second a date can be.</summary>
    private static readonly double Never = DateTimeOffset.MaxValue.ToUnixTimeSeconds();
}
