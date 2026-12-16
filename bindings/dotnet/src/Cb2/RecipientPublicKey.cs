using Cb2.Interop;

namespace Cb2;

/// <summary>
/// The key to seal other keys to with <see cref="KeySeal"/>. It may be public.
/// Any number of threads may use one key at once.
/// </summary>
public sealed class RecipientPublicKey : IDisposable
{
    internal RecipientPublicKey(RecipientPublicKeyHandle handle)
    {
        Handle = handle;
    }

    internal RecipientPublicKeyHandle Handle { get; }

    /// <summary>A recipient public key from its bytes, which are copied.</summary>
    /// <param name="bytes">The bytes of the key.</param>
    /// <returns>The recipient public key, which the caller disposes.</returns>
    /// <exception cref="Cb2Exception">The bytes are not a recipient public key.</exception>
    public static RecipientPublicKey FromBytes(ReadOnlySpan<byte> bytes)
    {
        NativeResult.Check(NativeMethods.RecipientPublicKeyFromBytes(bytes, (nuint)bytes.Length, out var handle));
        return new RecipientPublicKey(handle);
    }

    /// <summary>A recipient public key from its PASERK text, which starts with <c>kcb2.recipient.</c></summary>
    /// <param name="text">The PASERK text.</param>
    /// <returns>The recipient public key, which the caller disposes.</returns>
    /// <exception cref="Cb2Exception">The text is not a recipient public key.</exception>
    public static RecipientPublicKey FromPaserk(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        using var utf8 = new Utf8Buffer(text);
        NativeResult.Check(NativeMethods.RecipientPublicKeyFromPaserk(utf8.Bytes, utf8.Length, out var handle));
        return new RecipientPublicKey(handle);
    }

    /// <summary>The PASERK text of this key, which may be public.</summary>
    /// <returns>The text, which starts with <c>kcb2.recipient.</c></returns>
    public string ToPaserk() => NativeResult.RequiredText(NativeMethods.RecipientPublicKeyToPaserk(Handle));

    /// <summary>The PASERK id of this key, a digest that names it and may be public.</summary>
    /// <returns>The id, which starts with <c>kcb2.rid.</c></returns>
    public string ToPaserkId() => NativeResult.RequiredText(NativeMethods.RecipientPublicKeyPaserkId(Handle));

    /// <summary>Releases the key. A key that is never disposed is released when it is collected.</summary>
    public void Dispose() => Handle.Dispose();
}
