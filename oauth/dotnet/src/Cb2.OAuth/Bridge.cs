using System.Text.Json.Nodes;
using Microsoft.IdentityModel.Tokens;

namespace Cb2.OAuth;

/// <summary>
/// Everything of this package behind one object: JWTs become cb2 tokens, cb2 tokens become JWTs, and either can be
/// changed on the way. Safe to share between threads. Make one with a <see cref="BridgeBuilder"/>.
/// </summary>
public sealed class Bridge
{
    private const string Bearer = "Bearer ";
    private static readonly string[] Kept = ["origin", .. AccessTokens.Own];

    private readonly AccessTokens _tokens;
    private readonly SecretKey[] _pairs;
    private readonly IReadOnlyDictionary<string, Service> _services;
    private readonly string[] _names;
    private readonly Func<Draft, JsonObject, Task>? _change;
    private readonly Exchange? _exchange;
    private readonly HandOut? _handOut;
    private readonly SigningCredentials? _signing;

    internal Bridge(BridgeBuilder given, AccessKeys keys, SecretKey[] pairs)
    {
        _tokens = new AccessTokens(given.Issuer, keys);
        _pairs = pairs;
        _services = Service.Required(given.ServiceMap);
        _names = [.. _services.Keys];
        _change = given.Alter;
        _signing = given.Signing;
        if (given.Trusted.Count > 0)
            _exchange = new Exchange(new JwtVerifier(given.Trusted), _tokens, _services) { Alter = _change };
        if (_signing is not null)
            _handOut = new HandOut(_tokens, _names, given.Issuer, _signing, given.PartnerMap) { Alter = _change };
    }

    /// <summary>A provider's JWT becomes a cb2 token.</summary>
    /// <param name="jwt">The JWT, or a whole Authorization header with it.</param>
    /// <param name="service">The service the token is for.</param>
    /// <param name="options">What is special about this call.</param>
    /// <param name="cancellation">Stops fetching keys.</param>
    /// <returns>The token.</returns>
    /// <exception cref="OAuthException">It is refused.</exception>
    public async Task<string> FromJwtAsync(
        string? jwt, string service, CallOptions? options = null, CancellationToken cancellation = default)
    {
        var way = _exchange ?? throw new InvalidOperationException("No login provider is trusted.");
        return (await way.SwapAsync(Bare(jwt), service, options ?? new(), cancellation).ConfigureAwait(false)).Token;
    }

    /// <summary>A cb2 token becomes a JWT.</summary>
    /// <param name="token">The token, or a whole Authorization header with it.</param>
    /// <param name="partner">The partner the JWT is for.</param>
    /// <param name="options">What is special about this call.</param>
    /// <param name="cancellation">Stops fetching keys.</param>
    /// <returns>The JWT.</returns>
    /// <exception cref="OAuthException">It is refused.</exception>
    public async Task<string> ToJwtAsync(
        string? token, string partner, CallOptions? options = null, CancellationToken cancellation = default)
    {
        var way = _handOut ?? throw NoPartners();
        return (await way.SwapAsync(Bare(token), partner, options ?? new(), cancellation).ConfigureAwait(false)).Token;
    }

    /// <summary>A cb2 token becomes another one, for the same or another service. It ends when the old one does.</summary>
    /// <param name="token">The token, or a whole Authorization header with it.</param>
    /// <param name="service">The service the new token is for.</param>
    /// <param name="options">With the change.</param>
    /// <param name="cancellation">Stops fetching keys.</param>
    /// <returns>The new token.</returns>
    /// <exception cref="OAuthException">It is refused.</exception>
    public async Task<string> ChangeAsync(
        string? token, string service, CallOptions? options = null, CancellationToken cancellation = default)
    {
        options ??= new();
        var limits = Service.In(_services, service);
        var old = await _tokens.VerifyAnyAsync(Bare(token), _names, options.Rules, cancellation).ConfigureAwait(false);
        var has = ScopeNames.Of(old.Fields.Text("scope"));
        var draft = new Draft(false, service, old.Subject!, old.Fields.Text("client_id")!)
        {
            Scope = ScopeNames.Of(ScopeNames.Narrow(has, options.Scope, limits.Scopes)),
            Lifetime = limits.Lifetime,
        };
        foreach (var (name, value) in old.Fields.Where(claim => !Kept.Contains(claim.Key)))
            draft.Claims[name] = value?.DeepClone();
        await draft.ChangedAsync(old.Fields, _change, options.Alter).ConfigureAwait(false);
        if (old["origin"] is { } origin) draft.Claims["origin"] = origin.DeepClone();
        return _tokens.Issue(draft.ToGrant() with { NotAfter = old.ExpiresAt, Confirmation = old.Confirmation }).Token;
    }

    /// <summary>A new cb2 token for a user you signed in yourself.</summary>
    /// <param name="grant">What it says.</param>
    /// <returns>The token.</returns>
    /// <exception cref="OAuthException">The service was not named.</exception>
    public async Task<string> IssueAsync(Grant grant)
    {
        ArgumentNullException.ThrowIfNull(grant);
        var limits = Service.In(_services, grant.Audience);
        var draft = new Draft(false, grant.Audience, grant.Subject, grant.ClientId)
        {
            Scope = ScopeNames.Of(ScopeNames.Narrow(ScopeNames.Of(grant.Scope), grant.Scope, limits.Scopes)),
            Lifetime = limits.Lifetime is { } most && most < grant.Lifetime ? most : grant.Lifetime,
            Claims = grant.Claims?.DeepClone().AsObject() ?? [],
        };
        await draft.ChangedAsync([], _change).ConfigureAwait(false);
        return _tokens.Issue(draft.ToGrant() with { NotAfter = grant.NotAfter, Confirmation = grant.Confirmation }).Token;
    }

    /// <summary>Opens a cb2 token.</summary>
    /// <param name="token">The token, or a whole Authorization header with it.</param>
    /// <param name="service">The service that asks.</param>
    /// <param name="options">The scopes it has to allow, or the proof of a tied token.</param>
    /// <param name="cancellation">Stops fetching keys.</param>
    /// <returns>Its claims.</returns>
    /// <exception cref="OAuthException">It is refused.</exception>
    public Task<Claims> OpenAsync(
        string? token, string service, CallOptions? options = null, CancellationToken cancellation = default) =>
        _tokens.VerifyAsync(Bare(token), service, options?.Scope, options?.Rules, cancellation);

    /// <summary>What to tell a service that asks whether a token is good (RFC 7662).</summary>
    /// <param name="token">The token.</param>
    /// <param name="service">The service that asks, which you have authenticated.</param>
    /// <param name="cancellation">Stops fetching keys.</param>
    /// <returns>The JSON of the answer.</returns>
    public Task<JsonObject> IntrospectAsync(string token, string service, CancellationToken cancellation = default) =>
        Introspection.AnswerAsync(_tokens, Bare(token), service, cancellation);

    /// <summary>Answers a request to a token endpoint (RFC 8693) in both directions.</summary>
    /// <param name="form">The parameters of the request, each with every value it came with.</param>
    /// <param name="nonce">The nonce of the login an ID token is from, or null.</param>
    /// <param name="cancellation">Stops fetching keys.</param>
    /// <returns>The answer.</returns>
    public Task<EndpointAnswer> AnswerAsync(
        IEnumerable<KeyValuePair<string, string>> form, string? nonce = null, CancellationToken cancellation = default) =>
        new TokenEndpoint(_exchange, _handOut).AnswerAsync(form, nonce, cancellation);

    /// <summary>The public half of your signing key as a JSON Web Key Set, for your partners.</summary>
    /// <returns>The JSON text.</returns>
    public string Jwks()
    {
        var signing = _signing ?? throw NoPartners();
        var key = signing.Key as JsonWebKey ?? JsonWebKeyConverter.ConvertFromSecurityKey(signing.Key);
        var entry = new JsonObject { ["kty"] = key.Kty, ["kid"] = signing.Key.KeyId, ["alg"] = signing.Algorithm, ["use"] = "sig" };
        (string Name, string? Value)[] open = [("crv", key.Crv), ("x", key.X), ("y", key.Y), ("n", key.N), ("e", key.E)];
        foreach (var (name, value) in open.Where(part => !string.IsNullOrEmpty(part.Value))) entry[name] = value;
        return new JsonObject { ["keys"] = new JsonArray(entry) }.ToJsonString();
    }

    /// <summary>
    /// The document with your public cb2 keys, for services that check <c>cb2.public</c> tokens with
    /// <see cref="BridgeBuilder.KeysAt"/>.
    /// </summary>
    /// <returns>The JSON text.</returns>
    public string PublicKeys() => AccessKeys.Publish(_pairs);

    private static InvalidOperationException NoPartners() => new("Partners are needed to hand out JWTs.");

    private static string Bare(string? token) =>
        token?.StartsWith(Bearer, StringComparison.OrdinalIgnoreCase) == true ? token[Bearer.Length..].TrimStart() : token ?? "";
}
