using System.Net;
using System.Text.Json.Nodes;

namespace Cb2.OAuth;

/// <summary>
/// A key list behind an address: fetched when needed, and again for a key it does not have, at most every 30 seconds.
/// </summary>
internal sealed class RemoteKeys<TKey>
    where TKey : class
{
    private const int MaxBytes = 1_000_000;
    private static readonly TimeSpan Cooldown = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan Fresh = TimeSpan.FromMinutes(10);
    private static readonly HttpClient Client = new(new SocketsHttpHandler
    {
        AllowAutoRedirect = false,
        PooledConnectionLifetime = TimeSpan.FromMinutes(5),
    })
    {
        Timeout = TimeSpan.FromSeconds(5),
        MaxResponseContentBufferSize = MaxBytes,
    };

    private readonly Uri _address;
    private readonly Func<JsonArray, Dictionary<string, TKey>> _read;
    private readonly TimeProvider _time;
    private readonly object _gate = new();
    private Task? _refreshing;
    private volatile State _state = new([], null);

    internal RemoteKeys(Uri address, Func<JsonArray, Dictionary<string, TKey>> read, TimeProvider time)
    {
        var local = address.Scheme == Uri.UriSchemeHttp && address.IsLoopback;
        if (address.Scheme != Uri.UriSchemeHttps && !local)
            throw new ArgumentException($"The keys of an issuer have to come over https: {address}", nameof(address));
        _address = address;
        _read = read;
        _time = time;
    }

    private sealed record State(Dictionary<string, TKey> Keys, long? Fetched);

    internal async ValueTask<TKey?> FindAsync(string id, CancellationToken cancellation)
    {
        if (IsStale(_state, id)) await Refresh(id).WaitAsync(cancellation).ConfigureAwait(false);
        return _state.Keys.GetValueOrDefault(id);
    }

    private bool IsStale(State state, string id)
    {
        if (state.Fetched is not { } fetched) return true;
        var age = _time.GetElapsedTime(fetched);
        return age > Fresh || (!state.Keys.ContainsKey(id) && age > Cooldown);
    }

    /// <summary>One fetch at a time, which everyone who needs it waits for.</summary>
    private Task Refresh(string id)
    {
        lock (_gate)
        {
            if (_refreshing is { IsCompleted: false }) return _refreshing;
            return IsStale(_state, id) ? _refreshing = FetchAsync() : Task.CompletedTask;
        }
    }

    private async Task FetchAsync()
    {
        try
        {
            using var answer = await Client.GetAsync(_address).ConfigureAwait(false);
            if (answer.StatusCode != HttpStatusCode.OK)
                throw new HttpRequestException($"The key list answered {(int)answer.StatusCode}.");
            var text = await answer.Content.ReadAsStringAsync().ConfigureAwait(false);
            _state = new(_read((JsonArray)Json.Parse(text)["keys"]!), _time.GetTimestamp());
        }
        catch (Exception cause)
        {
            throw new OAuthException("temporarily_unavailable", "keys", cause);
        }
    }
}
