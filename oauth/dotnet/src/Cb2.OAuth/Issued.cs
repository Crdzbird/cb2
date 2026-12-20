namespace Cb2.OAuth;

/// <summary>A new token.</summary>
/// <param name="Token">The token.</param>
/// <param name="ExpiresIn">How long it lives.</param>
/// <param name="Scope">Its scope, names separated by one space; empty when it has none.</param>
public sealed record Issued(string Token, TimeSpan ExpiresIn, string Scope);
