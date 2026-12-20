namespace Cb2.OAuth;

/// <summary>A service tokens may be made for.</summary>
public sealed record Service
{
    /// <summary>The scopes its tokens may have, or null for all.</summary>
    public IReadOnlyCollection<string>? Scopes { get; init; }

    /// <summary>How long they live, or null for the usual.</summary>
    public TimeSpan? Lifetime { get; init; }

    /// <summary>Services with no limits of their own, for <see cref="Exchange"/> or <see cref="HandOut"/>.</summary>
    /// <param name="names">Their names.</param>
    /// <returns>The services by name.</returns>
    public static IReadOnlyDictionary<string, Service> Named(params string[] names) =>
        names.ToDictionary(name => name, _ => new Service());

    internal static Service In(IReadOnlyDictionary<string, Service> services, string? name) =>
        name is not null && services.TryGetValue(name, out var service)
            ? service
            : throw new OAuthException("invalid_target", "audience");

    internal static IReadOnlyDictionary<string, Service> Required(IReadOnlyDictionary<string, Service> services) =>
        services is { Count: > 0 }
            ? services
            : throw new ArgumentException("Name the services tokens may be made for.", nameof(services));
}
