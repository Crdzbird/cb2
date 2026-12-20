using System.Text.Json.Nodes;

namespace Cb2.OAuth;

/// <summary>What is special about one call of a <see cref="Bridge"/>.</summary>
public sealed record CallOptions
{
    /// <summary>
    /// Fewer scopes than the old token has, separated by one space; with <see cref="Bridge.OpenAsync"/> those it has to
    /// allow.
    /// </summary>
    public string? Scope { get; init; }

    /// <summary>The proof of a cb2 token tied to a client.</summary>
    public Rules? Rules { get; init; }

    /// <summary>What you know about a JWT, such as the nonce of a login.</summary>
    public JwtChecks? Checks { get; init; }

    internal Func<Draft, JsonObject, Task>? Alter { get; init; }

    /// <summary>The same with a function that alters this one token.</summary>
    /// <param name="change">Gets the draft and the claims of the old token. Throw to refuse.</param>
    /// <returns>New options.</returns>
    public CallOptions Change(Action<Draft, JsonObject> change)
    {
        ArgumentNullException.ThrowIfNull(change);
        return this with { Alter = Waiting(change) };
    }

    /// <summary>The same with a function that alters this one token and may wait, for a database for example.</summary>
    /// <param name="change">Gets the draft and the claims of the old token. Throw to refuse.</param>
    /// <returns>New options.</returns>
    public CallOptions Change(Func<Draft, JsonObject, Task> change)
    {
        ArgumentNullException.ThrowIfNull(change);
        return this with { Alter = change };
    }

    internal static Func<Draft, JsonObject, Task> Waiting(Action<Draft, JsonObject> change) => (draft, old) =>
    {
        change(draft, old);
        return Task.CompletedTask;
    };
}
