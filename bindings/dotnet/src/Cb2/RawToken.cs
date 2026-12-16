using Cb2.Interop;

namespace Cb2;

/// <summary>
/// <c>cb2.local</c> and <c>cb2.public</c> tokens around any bytes instead of claims. Nothing expires and no rule is
/// checked: use <see cref="Token"/> unless the message is not a set of claims.
/// </summary>
public static class RawToken
{
    /// <summary>Seals a message under a shared key.</summary>
    /// <param name="key">The key.</param>
    /// <param name="message">The message.</param>
    /// <param name="footer">Bytes that travel with the token in the clear and are authenticated with it.</param>
    /// <param name="implicitAssertion">Bytes bound to the token but not sent, which the reader must know.</param>
    /// <returns>The token.</returns>
    public static string Seal(
        LocalKey key, ReadOnlySpan<byte> message, ReadOnlySpan<byte> footer = default,
        ReadOnlySpan<byte> implicitAssertion = default)
    {
        ArgumentNullException.ThrowIfNull(key);
        using var access = key.Handle.Reading();
        NativeResult.Check(NativeMethods.LocalSeal(
            key.Handle, message, (nuint)message.Length, footer, (nuint)footer.Length,
            implicitAssertion, (nuint)implicitAssertion.Length, out var token, out var length));
        return NativeResult.Text(token, length);
    }

    /// <summary>Opens a token under a shared key.</summary>
    /// <param name="key">The key.</param>
    /// <param name="token">The token.</param>
    /// <param name="footer">The footer the token must carry.</param>
    /// <param name="implicitAssertion">The bytes the token was bound to.</param>
    /// <param name="maxTokenBytes">The longest token accepted, in bytes; 0 for the default of 16384.</param>
    /// <returns>The message, which is authentic.</returns>
    /// <exception cref="Cb2Exception">The token is refused; the code says why.</exception>
    public static byte[] Open(
        LocalKey key, string token, ReadOnlySpan<byte> footer = default,
        ReadOnlySpan<byte> implicitAssertion = default, int maxTokenBytes = 0)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(token);
        ArgumentOutOfRangeException.ThrowIfNegative(maxTokenBytes);
        using var utf8 = new Utf8Buffer(token);
        using var access = key.Handle.Reading();
        NativeResult.Check(NativeMethods.LocalOpen(
            key.Handle, utf8.Bytes, utf8.Length, footer, (nuint)footer.Length,
            implicitAssertion, (nuint)implicitAssertion.Length, (nuint)maxTokenBytes,
            out var message, out var length));
        return NativeResult.Bytes(message, length);
    }

    /// <summary>Signs a message, which anyone can read.</summary>
    /// <param name="key">The key.</param>
    /// <param name="message">The message.</param>
    /// <param name="footer">Bytes that travel with the token in the clear and are authenticated with it.</param>
    /// <param name="implicitAssertion">Bytes bound to the token but not sent, which the reader must know.</param>
    /// <returns>The token.</returns>
    public static string Sign(
        SecretKey key, ReadOnlySpan<byte> message, ReadOnlySpan<byte> footer = default,
        ReadOnlySpan<byte> implicitAssertion = default)
    {
        ArgumentNullException.ThrowIfNull(key);
        using var access = key.Handle.Reading();
        NativeResult.Check(NativeMethods.PublicSign(
            key.Handle, message, (nuint)message.Length, footer, (nuint)footer.Length,
            implicitAssertion, (nuint)implicitAssertion.Length, out var token, out var length));
        return NativeResult.Text(token, length);
    }

    /// <summary>Verifies a token and returns its message.</summary>
    /// <param name="key">The key.</param>
    /// <param name="token">The token.</param>
    /// <param name="footer">The footer the token must carry.</param>
    /// <param name="implicitAssertion">The bytes the token was bound to.</param>
    /// <param name="maxTokenBytes">The longest token accepted, in bytes; 0 for the default of 16384.</param>
    /// <returns>The message, which is authentic.</returns>
    /// <exception cref="Cb2Exception">The token is refused; the code says why.</exception>
    public static byte[] Verify(
        PublicKey key, string token, ReadOnlySpan<byte> footer = default,
        ReadOnlySpan<byte> implicitAssertion = default, int maxTokenBytes = 0)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(token);
        ArgumentOutOfRangeException.ThrowIfNegative(maxTokenBytes);
        using var utf8 = new Utf8Buffer(token);
        using var access = key.Handle.Reading();
        NativeResult.Check(NativeMethods.PublicVerify(
            key.Handle, utf8.Bytes, utf8.Length, footer, (nuint)footer.Length,
            implicitAssertion, (nuint)implicitAssertion.Length, (nuint)maxTokenBytes,
            out var message, out var length));
        return NativeResult.Bytes(message, length);
    }
}
