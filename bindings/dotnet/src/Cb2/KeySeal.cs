using Cb2.Interop;

namespace Cb2;

/// <summary>Encrypts a shared key to a recipient, who needs to share nothing with the sender.</summary>
public static class KeySeal
{
    /// <summary>Seals a key to a recipient.</summary>
    /// <param name="key">The key to send or store.</param>
    /// <param name="recipient">The public key of the recipient.</param>
    /// <returns>The text, which starts with <c>kcb2.seal.</c></returns>
    public static string Seal(LocalKey key, RecipientPublicKey recipient)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(recipient);
        NativeResult.Check(NativeMethods.Seal(recipient.Handle, key.Handle, out var text));
        return NativeResult.RequiredText(text);
    }

    /// <summary>Opens a sealed key.</summary>
    /// <param name="text">The text.</param>
    /// <param name="recipient">The key it was sealed to.</param>
    /// <returns>The key, which the caller disposes.</returns>
    /// <exception cref="Cb2Exception">The text is not authentic, or was made for another key.</exception>
    public static LocalKey Unseal(string text, RecipientKey recipient)
    {
        ArgumentNullException.ThrowIfNull(text);
        ArgumentNullException.ThrowIfNull(recipient);
        using var utf8 = new Utf8Buffer(text);
        NativeResult.Check(NativeMethods.Unseal(utf8.Bytes, utf8.Length, recipient.Handle, out var key));
        return new LocalKey(key);
    }
}
