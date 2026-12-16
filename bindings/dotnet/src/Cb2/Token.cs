using Cb2.Interop;

namespace Cb2;

/// <summary>
/// Tokens that carry claims: <c>cb2.local</c> tokens under a shared key, and <c>cb2.public</c> tokens under a signing
/// key.
/// </summary>
public static class Token
{
    /// <summary>Seals claims into a token under a shared key, which also hides them.</summary>
    /// <param name="key">The key.</param>
    /// <param name="claims">The claims.</param>
    /// <param name="implicitAssertion">Bytes bound to the token but not sent, which the reader must know.</param>
    /// <returns>The token.</returns>
    /// <exception cref="Cb2Exception">The claims are refused.</exception>
    public static string Seal(
        LocalKey key, Claims claims, ReadOnlySpan<byte> implicitAssertion = default)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(claims);
        using var json = claims.ToUtf8();
        using var access = key.Handle.Reading();
        NativeResult.Check(NativeMethods.TokenSeal(
            key.Handle, json.Bytes, json.Length, implicitAssertion, (nuint)implicitAssertion.Length,
            out var token, out var length));
        return NativeResult.Text(token, length);
    }

    /// <summary>Signs claims into a token under a signing key, for anyone to read.</summary>
    /// <param name="key">The key.</param>
    /// <param name="claims">The claims.</param>
    /// <param name="implicitAssertion">Bytes bound to the token but not sent, which the reader must know.</param>
    /// <returns>The token.</returns>
    /// <exception cref="Cb2Exception">The claims are refused.</exception>
    public static string Sign(
        SecretKey key, Claims claims, ReadOnlySpan<byte> implicitAssertion = default)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(claims);
        using var json = claims.ToUtf8();
        using var access = key.Handle.Reading();
        NativeResult.Check(NativeMethods.TokenSign(
            key.Handle, json.Bytes, json.Length, implicitAssertion, (nuint)implicitAssertion.Length,
            out var token, out var length));
        return NativeResult.Text(token, length);
    }

    /// <summary>Opens a token and checks its claims against the rules.</summary>
    /// <param name="key">The key.</param>
    /// <param name="token">The token.</param>
    /// <param name="rules">What the token must satisfy.</param>
    /// <param name="implicitAssertion">The bytes the token was bound to.</param>
    /// <returns>The claims, which are authentic and satisfy the rules.</returns>
    /// <exception cref="Cb2Exception">The token is refused; the code says why.</exception>
    public static unsafe Claims Open(
        LocalKey key, string token, Rules rules, ReadOnlySpan<byte> implicitAssertion = default)
    {
        ArgumentNullException.ThrowIfNull(key);
        using var check = new ClaimsCheck(token, rules);
        using var access = key.Handle.Reading();
        var code = NativeMethods.TokenOpen(
            key.Handle, check.Token.Bytes, check.Token.Length, check.Rules.Bytes, check.Rules.Length,
            implicitAssertion, (nuint)implicitAssertion.Length, check.Replay.Token, check.Replay.Proof,
            check.Replay.User, out var claims, out var length);
        return check.Claims(code, claims, length);
    }

    /// <summary>Verifies a token and checks its claims against the rules.</summary>
    /// <param name="key">The key.</param>
    /// <param name="token">The token.</param>
    /// <param name="rules">What the token must satisfy.</param>
    /// <param name="implicitAssertion">The bytes the token was bound to.</param>
    /// <returns>The claims, which are authentic and satisfy the rules.</returns>
    /// <exception cref="Cb2Exception">The token is refused; the code says why.</exception>
    public static unsafe Claims Verify(
        PublicKey key, string token, Rules rules, ReadOnlySpan<byte> implicitAssertion = default)
    {
        ArgumentNullException.ThrowIfNull(key);
        using var check = new ClaimsCheck(token, rules);
        using var access = key.Handle.Reading();
        var code = NativeMethods.TokenVerify(
            key.Handle, check.Token.Bytes, check.Token.Length, check.Rules.Bytes, check.Rules.Length,
            implicitAssertion, (nuint)implicitAssertion.Length, check.Replay.Token, check.Replay.Proof,
            check.Replay.User, out var claims, out var length);
        return check.Claims(code, claims, length);
    }

    /// <summary>The key id a token names, to choose the key with. It is not verified.</summary>
    /// <param name="token">The token.</param>
    /// <returns>The key id, or null when the token names none or the text is not a token.</returns>
    public static string? PeekKeyId(string token)
    {
        ArgumentNullException.ThrowIfNull(token);
        using var utf8 = new Utf8Buffer(token);
        NativeResult.Check(NativeMethods.PeekKeyId(utf8.Bytes, utf8.Length, out var id));
        return NativeResult.Text(id);
    }
}
