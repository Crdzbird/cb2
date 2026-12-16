using Cb2.Interop;

namespace Cb2;

/// <summary>
/// The compact tokens <c>cb3.local</c> and <c>cb3.public</c>: the claims, rules and verdicts of <see cref="Token"/> in
/// fewer bytes. The format is experimental and may still change. Custom numbers must be 64-bit integers.
/// </summary>
public static class Compact
{
    /// <summary>The length of a key digest.</summary>
    public const int KeyDigestBytes = 16;

    /// <summary>Seals claims into a token under a shared key, which also hides them.</summary>
    /// <param name="key">The key.</param>
    /// <param name="claims">The claims.</param>
    /// <param name="implicitAssertion">Bytes bound to the token but not sent, which the reader must know.</param>
    /// <param name="table">The claim table shared with whoever opens the token, or null for none.</param>
    /// <returns>The token.</returns>
    /// <exception cref="Cb2Exception">The claims are refused.</exception>
    public static string Seal(
        LocalKey key, Claims claims, ReadOnlySpan<byte> implicitAssertion = default, ClaimTable? table = null)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(claims);
        using var json = claims.ToUtf8();
        using var access = key.Handle.Reading();
        NativeResult.Check(NativeMethods.CompactSeal(
            key.Handle, ClaimTable.HandleOf(table), json.Bytes, json.Length,
            implicitAssertion, (nuint)implicitAssertion.Length, out var token, out var length));
        return NativeResult.Text(token, length);
    }

    /// <summary>Signs claims into a token under a signing key, for anyone to read.</summary>
    /// <param name="key">The key.</param>
    /// <param name="claims">The claims.</param>
    /// <param name="implicitAssertion">Bytes bound to the token but not sent, which the reader must know.</param>
    /// <param name="table">The claim table shared with whoever opens the token, or null for none.</param>
    /// <returns>The token.</returns>
    /// <exception cref="Cb2Exception">The claims are refused.</exception>
    public static string Sign(
        SecretKey key, Claims claims, ReadOnlySpan<byte> implicitAssertion = default, ClaimTable? table = null)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(claims);
        using var json = claims.ToUtf8();
        using var access = key.Handle.Reading();
        NativeResult.Check(NativeMethods.CompactSign(
            key.Handle, ClaimTable.HandleOf(table), json.Bytes, json.Length,
            implicitAssertion, (nuint)implicitAssertion.Length, out var token, out var length));
        return NativeResult.Text(token, length);
    }

    /// <summary>Opens a token and checks its claims against the rules.</summary>
    /// <param name="key">The key.</param>
    /// <param name="token">The token.</param>
    /// <param name="rules">What the token must satisfy.</param>
    /// <param name="implicitAssertion">The bytes the token was bound to.</param>
    /// <param name="table">The claim table the token was made under, or null for none.</param>
    /// <returns>The claims, which are authentic and satisfy the rules.</returns>
    /// <exception cref="Cb2Exception">The token is refused; the code says why.</exception>
    public static unsafe Claims Open(
        LocalKey key, string token, Rules rules, ReadOnlySpan<byte> implicitAssertion = default,
        ClaimTable? table = null)
    {
        ArgumentNullException.ThrowIfNull(key);
        using var check = new ClaimsCheck(token, rules);
        using var access = key.Handle.Reading();
        var code = NativeMethods.CompactOpen(
            key.Handle, ClaimTable.HandleOf(table), check.Token.Bytes, check.Token.Length,
            check.Rules.Bytes, check.Rules.Length, implicitAssertion, (nuint)implicitAssertion.Length,
            check.Replay.Token, check.Replay.Proof, check.Replay.User, out var claims, out var length);
        return check.Claims(code, claims, length);
    }

    /// <summary>Verifies a token and checks its claims against the rules.</summary>
    /// <param name="key">The key.</param>
    /// <param name="token">The token.</param>
    /// <param name="rules">What the token must satisfy.</param>
    /// <param name="implicitAssertion">The bytes the token was bound to.</param>
    /// <param name="table">The claim table the token was made under, or null for none.</param>
    /// <returns>The claims, which are authentic and satisfy the rules.</returns>
    /// <exception cref="Cb2Exception">The token is refused; the code says why.</exception>
    public static unsafe Claims Verify(
        PublicKey key, string token, Rules rules, ReadOnlySpan<byte> implicitAssertion = default,
        ClaimTable? table = null)
    {
        ArgumentNullException.ThrowIfNull(key);
        using var check = new ClaimsCheck(token, rules);
        using var access = key.Handle.Reading();
        var code = NativeMethods.CompactVerify(
            key.Handle, ClaimTable.HandleOf(table), check.Token.Bytes, check.Token.Length,
            check.Rules.Bytes, check.Rules.Length, implicitAssertion, (nuint)implicitAssertion.Length,
            check.Replay.Token, check.Replay.Proof, check.Replay.User, out var claims, out var length);
        return check.Claims(code, claims, length);
    }

    /// <summary>The digest of the key id a compact token names, to choose the key with. It is not verified.</summary>
    /// <param name="token">The token.</param>
    /// <returns>The digest, or null when the token names no key or the text is not a compact token.</returns>
    public static byte[]? PeekKeyDigest(string token)
    {
        ArgumentNullException.ThrowIfNull(token);
        using var utf8 = new Utf8Buffer(token);
        NativeResult.Check(NativeMethods.CompactPeekKeyDigest(utf8.Bytes, utf8.Length, out var digest));
        return digest == 0 ? null : NativeResult.Bytes(digest, KeyDigestBytes);
    }

    /// <summary>The digest by which a compact token names a key id.</summary>
    /// <param name="keyId">The key id.</param>
    /// <returns>The digest, of <see cref="KeyDigestBytes"/> bytes.</returns>
    /// <exception cref="Cb2Exception">The id has control or invisible characters.</exception>
    public static byte[] KeyDigest(string keyId)
    {
        ArgumentNullException.ThrowIfNull(keyId);
        using var utf8 = new Utf8Buffer(keyId);
        NativeResult.Check(NativeMethods.CompactKeyDigest(utf8.Bytes, utf8.Length, out var digest));
        return NativeResult.Bytes(digest, KeyDigestBytes);
    }
}
