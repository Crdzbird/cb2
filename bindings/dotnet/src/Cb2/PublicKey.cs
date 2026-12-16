using Cb2.Interop;

namespace Cb2;

/// <summary>
/// The key that verifies signed tokens. It may be public.
/// Any number of threads may use one key at once.
/// </summary>
public sealed class PublicKey : IDisposable
{
    internal PublicKey(PublicKeyHandle handle)
    {
        Handle = handle;
    }

    internal PublicKeyHandle Handle { get; }

    /// <summary>
    /// The id that tokens under this key carry, so that a reader can choose the key; null for tokens without one. It is
    /// the PASERK id of the key until it is set.
    /// </summary>
    /// <exception cref="Cb2Exception">The id has control or invisible characters.</exception>
    public string? KeyId
    {
        get
        {
            using var access = Handle.Reading();
            return NativeResult.Text(NativeMethods.PublicKeyKeyId(Handle));
        }

        set
        {
            using var access = Handle.Changing();
            if (value is null)
            {
                NativeMethods.PublicKeyClearKeyId(Handle);
                return;
            }
            using var id = new Utf8Buffer(value);
            NativeResult.Check(NativeMethods.PublicKeySetKeyId(Handle, id.Bytes, id.Length));
        }
    }

    /// <summary>A public key from its bytes, which are copied.</summary>
    /// <param name="bytes">The bytes of the key.</param>
    /// <returns>The public key, which the caller disposes.</returns>
    /// <exception cref="Cb2Exception">The bytes are not a public key.</exception>
    public static PublicKey FromBytes(ReadOnlySpan<byte> bytes)
    {
        NativeResult.Check(NativeMethods.PublicKeyFromBytes(bytes, (nuint)bytes.Length, out var handle));
        return new PublicKey(handle);
    }

    /// <summary>A public key from its PASERK text, which starts with <c>kcb2.public.</c></summary>
    /// <param name="text">The PASERK text.</param>
    /// <returns>The public key, which the caller disposes.</returns>
    /// <exception cref="Cb2Exception">The text is not a public key.</exception>
    public static PublicKey FromPaserk(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        using var utf8 = new Utf8Buffer(text);
        NativeResult.Check(NativeMethods.PublicKeyFromPaserk(utf8.Bytes, utf8.Length, out var handle));
        return new PublicKey(handle);
    }

    /// <summary>The PASERK text of this key, which may be public.</summary>
    /// <returns>The text, which starts with <c>kcb2.public.</c></returns>
    public string ToPaserk() => NativeResult.RequiredText(NativeMethods.PublicKeyToPaserk(Handle));

    /// <summary>The PASERK id of this key, a digest that names it and may be public.</summary>
    /// <returns>The id, which starts with <c>kcb2.pid.</c></returns>
    public string ToPaserkId() => NativeResult.RequiredText(NativeMethods.PublicKeyPaserkId(Handle));

    /// <summary>Releases the key. A key that is never disposed is released when it is collected.</summary>
    public void Dispose() => Handle.Dispose();
}
