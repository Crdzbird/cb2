namespace Cb2.OAuth;

/// <summary>Scopes: names separated by one space.</summary>
internal static class ScopeNames
{
    internal static string[] Of(string? text) =>
        (text ?? "").Split(' ', StringSplitOptions.RemoveEmptyEntries).Distinct().ToArray();

    /// <summary>What the old token has, cut to what the service allows; asked names have to be among them.</summary>
    internal static string Narrow(IEnumerable<string> has, string? asked, IReadOnlyCollection<string>? allowed)
    {
        var possible = has.Where(name => allowed is null || allowed.Contains(name)).ToArray();
        var names = asked is null ? possible : Of(asked);
        return names.Except(possible).Any()
            ? throw new OAuthException("invalid_scope", "scope")
            : string.Join(' ', names);
    }
}
