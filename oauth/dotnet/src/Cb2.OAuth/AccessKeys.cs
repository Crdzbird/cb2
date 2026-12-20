using System.Text.Json.Nodes;

namespace Cb2.OAuth;

/// <summary>The keys of access tokens. The caller keeps them undisposed for as long as this is used.</summary>
public sealed class AccessKeys
{
    private readonly Func<Claims, byte[], string>? _make;
    private readonly Func<string, CancellationToken, ValueTask<Opener?>> _find;

    private AccessKeys(Func<Claims, byte[], string>? make, Func<string, CancellationToken, ValueTask<Opener?>> find)
    {
        _make = make;
        _find = find;
    }

    /// <summary>Opens a token under rules and an implicit assertion.</summary>
    internal delegate Claims Opener(string token, Rules rules, byte[] bound);

    /// <summary>Shared keys, for <c>cb2.local</c> tokens.</summary>
    /// <param name="current">The key that issues.</param>
    /// <param name="others">Other keys still accepted.</param>
    /// <returns>The keys.</returns>
    public static AccessKeys Shared(LocalKey current, params LocalKey[] others) =>
        new((claims, bound) => Token.Seal(current, claims, bound), In([current, .. others], key => key.KeyId, key =>
            (token, rules, bound) => Token.Open(key, token, rules, bound)));

    /// <summary>Signing pairs, for <c>cb2.public</c> tokens.</summary>
    /// <param name="current">The pair that issues.</param>
    /// <param name="others">Other pairs still accepted.</param>
    /// <returns>The keys.</returns>
    public static AccessKeys Signing(SecretKey current, params SecretKey[] others) =>
        new((claims, bound) => Token.Sign(current, claims, bound), In([current, .. others], key => key.KeyId, key =>
            Verifier(key.ToPublicKey(), key.KeyId!)));

    /// <summary>Public keys, for a service that only checks <c>cb2.public</c> tokens.</summary>
    /// <param name="keys">The keys accepted.</param>
    /// <returns>The keys.</returns>
    public static AccessKeys Checking(params PublicKey[] keys) =>
        new(null, In(keys, key => key.KeyId, key => Verifier(key, key.KeyId!)));

    /// <summary>
    /// The public keys behind the address of a list made by <see cref="Publish"/>. It is fetched when needed, and
    /// again for a key it does not have.
    /// </summary>
    /// <param name="address">An https address, or http on this computer.</param>
    /// <param name="time">The clock, for tests.</param>
    /// <returns>The keys.</returns>
    public static AccessKeys At(Uri address, TimeProvider? time = null)
    {
        ArgumentNullException.ThrowIfNull(address);
        return new(null, new RemoteKeys<Opener>(address, Read, time ?? TimeProvider.System).FindAsync);
    }

    /// <summary>The document with your public keys, for services that check <c>cb2.public</c> tokens. Serve it as JSON.</summary>
    /// <param name="keys">The pairs tokens are or will be signed with.</param>
    /// <returns>The JSON text.</returns>
    public static string Publish(params SecretKey[] keys)
    {
        var entries = keys.Select(key =>
        {
            using var half = key.ToPublicKey();
            return (JsonNode)new JsonObject { ["kid"] = key.KeyId, ["key"] = half.ToPaserk() };
        });
        return new JsonObject { ["keys"] = new JsonArray(entries.ToArray()) }.ToJsonString();
    }

    internal ValueTask<Opener?> FindAsync(string id, CancellationToken cancellation) => _find(id, cancellation);

    internal string Make(Claims claims, byte[] bound) =>
        _make is null
            ? throw new InvalidOperationException("These keys can check tokens and not issue them.")
            : _make(claims, bound);

    private static Dictionary<string, Opener> Read(JsonArray entries) =>
        entries.OfType<JsonObject>().ToDictionary(
            entry => entry.Text("kid")!,
            entry => Verifier(PublicKey.FromPaserk(entry.Text("key")!), entry.Text("kid")!));

    /// <summary>The key takes the id it is known under, since a token is checked against the id of its key.</summary>
    private static Opener Verifier(PublicKey key, string id)
    {
        key.KeyId = id;
        return (token, rules, bound) => Token.Verify(key, token, rules, bound);
    }

    private static Func<string, CancellationToken, ValueTask<Opener?>> In<TKey>(
        TKey[] keys, Func<TKey, string?> id, Func<TKey, Opener> opener)
    {
        if (keys.Length == 0 || keys.Any(key => id(key) is null) || keys.Select(id).Distinct().Count() != keys.Length)
            throw new ArgumentException("Every key needs an id of its own.", nameof(keys));
        var all = keys.ToDictionary(key => id(key)!, opener);
        return (name, _) => ValueTask.FromResult(all.GetValueOrDefault(name));
    }
}
