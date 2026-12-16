using Cb2.Interop;

namespace Cb2;

/// <summary>Encrypts a shared key under another one, to store it or send it.</summary>
public static class KeyWrap
{
    /// <summary>Wraps a key.</summary>
    /// <param name="key">The key to send or store.</param>
    /// <param name="wrappingKey">The key to wrap it with.</param>
    /// <returns>The text, which starts with <c>kcb2.local-wrap.</c></returns>
    public static string Wrap(LocalKey key, LocalKey wrappingKey)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(wrappingKey);
        NativeResult.Check(NativeMethods.Wrap(wrappingKey.Handle, key.Handle, out var text));
        return NativeResult.RequiredText(text);
    }

    /// <summary>Opens a wrapped key.</summary>
    /// <param name="text">The text.</param>
    /// <param name="wrappingKey">The key it was wrapped with.</param>
    /// <returns>The key, which the caller disposes.</returns>
    /// <exception cref="Cb2Exception">The text is not authentic, or was made for another key.</exception>
    public static LocalKey Unwrap(string text, LocalKey wrappingKey)
    {
        ArgumentNullException.ThrowIfNull(text);
        ArgumentNullException.ThrowIfNull(wrappingKey);
        using var utf8 = new Utf8Buffer(text);
        NativeResult.Check(NativeMethods.Unwrap(utf8.Bytes, utf8.Length, wrappingKey.Handle, out var key));
        return new LocalKey(key);
    }
}
