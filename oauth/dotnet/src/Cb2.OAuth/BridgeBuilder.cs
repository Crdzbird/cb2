using System.Text.Json.Nodes;
using Microsoft.IdentityModel.Tokens;

namespace Cb2.OAuth;

/// <summary>Collects what a <see cref="Bridge"/> needs.</summary>
/// <param name="issuer">Your own name in the tokens.</param>
public sealed class BridgeBuilder(string issuer)
{
    private readonly List<JwtIssuer> _trust = [];
    private string[] _keys = [];
    private Uri? _keysAt;

    internal string Issuer { get; } = issuer;

    internal IReadOnlyDictionary<string, Service> ServiceMap { get; private set; } = new Dictionary<string, Service>();

    internal IReadOnlyDictionary<string, Service> PartnerMap { get; private set; } = new Dictionary<string, Service>();

    internal SigningCredentials? Signing { get; private set; }

    internal Func<Draft, JsonObject, Task>? Alter { get; private set; }

    internal IReadOnlyCollection<JwtIssuer> Trusted => _trust;

    /// <summary>Sets your keys by their kcb2.local or kcb2.secret texts, all of one kind.</summary>
    /// <param name="texts">The first makes tokens, all are accepted.</param>
    /// <returns>This.</returns>
    public BridgeBuilder Key(params string[] texts)
    {
        _keys = texts;
        return this;
    }

    /// <summary>
    /// For a service that only checks: sets the address of the issuer's <see cref="Bridge.PublicKeys"/>, in place of a
    /// key.
    /// </summary>
    /// <param name="address">An https address, or http on this computer.</param>
    /// <returns>This.</returns>
    public BridgeBuilder KeysAt(Uri address)
    {
        _keysAt = address;
        return this;
    }

    /// <summary>Adds login providers whose JWTs you take; see <see cref="Providers"/>.</summary>
    /// <param name="providers">The providers.</param>
    /// <returns>This.</returns>
    public BridgeBuilder Trust(params JwtIssuer[] providers)
    {
        _trust.AddRange(providers);
        return this;
    }

    /// <summary>Names what tokens may be for.</summary>
    /// <param name="names">The names.</param>
    /// <returns>This.</returns>
    public BridgeBuilder Services(params string[] names) => Services(Service.Named(names));

    /// <summary>Names what tokens may be for, with limits.</summary>
    /// <param name="services">The services by name.</param>
    /// <returns>This.</returns>
    public BridgeBuilder Services(IReadOnlyDictionary<string, Service> services)
    {
        ServiceMap = services;
        return this;
    }

    /// <summary>Names the outside services that get a JWT.</summary>
    /// <param name="signing">A key pair made for this alone, with a key id.</param>
    /// <param name="names">The names of the partners.</param>
    /// <returns>This.</returns>
    public BridgeBuilder Partners(SigningCredentials signing, params string[] names) =>
        Partners(signing, Service.Named(names));

    /// <summary>Names the outside services that get a JWT, with limits.</summary>
    /// <param name="signing">A key pair made for this alone, with a key id.</param>
    /// <param name="partners">The partners by name.</param>
    /// <returns>This.</returns>
    public BridgeBuilder Partners(SigningCredentials signing, IReadOnlyDictionary<string, Service> partners)
    {
        Signing = signing;
        PartnerMap = partners;
        return this;
    }

    /// <summary>Sets what sees every token before it is made, and may alter it.</summary>
    /// <param name="change">Gets the draft and the claims of the old token. Throw to refuse.</param>
    /// <returns>This.</returns>
    public BridgeBuilder Change(Action<Draft, JsonObject> change)
    {
        ArgumentNullException.ThrowIfNull(change);
        Alter = CallOptions.Waiting(change);
        return this;
    }

    /// <summary>Sets what sees every token before it is made, may alter it, and may wait, for a database for example.</summary>
    /// <param name="change">Gets the draft and the claims of the old token. Throw to refuse.</param>
    /// <returns>This.</returns>
    public BridgeBuilder Change(Func<Draft, JsonObject, Task> change)
    {
        Alter = change;
        return this;
    }

    /// <summary>Makes the bridge.</summary>
    /// <returns>The bridge.</returns>
    public Bridge Build()
    {
        if ((_keys.Length == 0) == (_keysAt is null)) throw new ArgumentException("Give either Key or KeysAt.");
        if (_keysAt is { } address) return new(this, AccessKeys.At(address), []);
        if (_keys.All(text => text.StartsWith("kcb2.local.", StringComparison.Ordinal)))
        {
            var shared = _keys.Select(LocalKey.FromPaserk).ToArray();
            return new(this, AccessKeys.Shared(shared[0], shared[1..]), []);
        }
        if (!_keys.All(text => text.StartsWith("kcb2.secret.", StringComparison.Ordinal)))
            throw new ArgumentException("The keys are all kcb2.local or all kcb2.secret texts.");
        var pairs = _keys.Select(SecretKey.FromPaserk).ToArray();
        return new(this, AccessKeys.Signing(pairs[0], pairs[1..]), pairs);
    }
}
