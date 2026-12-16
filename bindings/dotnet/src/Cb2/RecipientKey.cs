using Cb2.Interop;

namespace Cb2;

/// <summary>
/// The key that opens what was sealed to its public half with <see cref="KeySeal"/>.
/// Any number of threads may use one key at once.
/// </summary>
public sealed class RecipientKey : IDisposable
{
    internal RecipientKey(RecipientKeyHandle handle)
    {
        Handle = handle;
    }

    internal RecipientKeyHandle Handle { get; }

    /// <summary>A new random recipient key.</summary>
    /// <returns>The recipient key, which the caller disposes.</returns>
    public static RecipientKey Generate()
    {
        NativeResult.Check(NativeMethods.RecipientKeyGenerate(out var handle));
        return new RecipientKey(handle);
    }

    /// <summary>A recipient key from its bytes, which are copied.</summary>
    /// <param name="bytes">The bytes of the key.</param>
    /// <returns>The recipient key, which the caller disposes.</returns>
    /// <exception cref="Cb2Exception">The bytes are not a recipient key.</exception>
    public static RecipientKey FromBytes(ReadOnlySpan<byte> bytes)
    {
        NativeResult.Check(NativeMethods.RecipientKeyFromBytes(bytes, (nuint)bytes.Length, out var handle));
        return new RecipientKey(handle);
    }

    /// <summary>A recipient key from its PASERK text, which starts with <c>kcb2.recipient-secret.</c></summary>
    /// <param name="text">The PASERK text.</param>
    /// <returns>The recipient key, which the caller disposes.</returns>
    /// <exception cref="Cb2Exception">The text is not a recipient key.</exception>
    public static RecipientKey FromPaserk(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        using var utf8 = new Utf8Buffer(text);
        NativeResult.Check(NativeMethods.RecipientKeyFromPaserk(utf8.Bytes, utf8.Length, out var handle));
        return new RecipientKey(handle);
    }

    /// <summary>The PASERK text of this key. It is the secret itself: store it as one, and never log it.</summary>
    /// <returns>The text, which starts with <c>kcb2.recipient-secret.</c></returns>
    public string ToPaserk() => NativeResult.RequiredText(NativeMethods.RecipientKeyToPaserk(Handle));

    /// <summary>The key that others seal to.</summary>
    /// <returns>The public key, which the caller disposes.</returns>
    public RecipientPublicKey ToPublicKey()
    {
        NativeResult.Check(NativeMethods.RecipientKeyPublicKey(Handle, out var handle));
        return new RecipientPublicKey(handle);
    }

    /// <summary>The PASERK id of this key, a digest that names it and may be public.</summary>
    /// <returns>The id, which starts with <c>kcb2.rid.</c></returns>
    public string ToPaserkId() => NativeResult.RequiredText(NativeMethods.RecipientKeyPaserkId(Handle));

    /// <summary>Wipes and releases the key. A key that is never disposed is released when it is collected.</summary>
    public void Dispose() => Handle.Dispose();
}
