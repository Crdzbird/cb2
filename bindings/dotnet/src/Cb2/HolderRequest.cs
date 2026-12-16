namespace Cb2;

/// <summary>The request a holder proof is made for, and checked against.</summary>
/// <param name="Method">The request method, such as <c>GET</c>.</param>
/// <param name="Target">The request target, an absolute http or https URI.</param>
/// <param name="Nonce">The nonce the server issued, or null for none.</param>
public sealed record HolderRequest(string Method, string Target, string? Nonce = null);
