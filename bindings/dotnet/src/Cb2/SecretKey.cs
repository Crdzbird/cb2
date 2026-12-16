using Cb2.Interop;

namespace Cb2;

/// <summary>
/// The key that signs tokens, Ed25519 and ML-DSA-65 together. A client also proves with one that a token is its own.
/// Any number of threads may use one key at once.
/// </summary>
public sealed class SecretKey : IDisposable
{
    internal SecretKey(SecretKeyHandle handle)
    {
        Handle = handle;
    }

    internal SecretKeyHandle Handle { get; }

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
            return NativeResult.Text(NativeMethods.SecretKeyKeyId(Handle));
        }

        set
        {
            using var access = Handle.Changing();
            if (value is null)
            {
                NativeMethods.SecretKeyClearKeyId(Handle);
                return;
            }
            using var id = new Utf8Buffer(value);
            NativeResult.Check(NativeMethods.SecretKeySetKeyId(Handle, id.Bytes, id.Length));
        }
    }

    /// <summary>A new random signing key.</summary>
    /// <returns>The signing key, which the caller disposes.</returns>
    public static SecretKey Generate()
    {
        NativeResult.Check(NativeMethods.SecretKeyGenerate(out var handle));
        return new SecretKey(handle);
    }

    /// <summary>A signing key from its bytes, which are copied.</summary>
    /// <param name="bytes">The bytes of the key.</param>
    /// <returns>The signing key, which the caller disposes.</returns>
    /// <exception cref="Cb2Exception">The bytes are not a signing key.</exception>
    public static SecretKey FromBytes(ReadOnlySpan<byte> bytes)
    {
        NativeResult.Check(NativeMethods.SecretKeyFromBytes(bytes, (nuint)bytes.Length, out var handle));
        return new SecretKey(handle);
    }

    /// <summary>A signing key from its PASERK text, which starts with <c>kcb2.secret.</c></summary>
    /// <param name="text">The PASERK text.</param>
    /// <returns>The signing key, which the caller disposes.</returns>
    /// <exception cref="Cb2Exception">The text is not a signing key.</exception>
    public static SecretKey FromPaserk(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        using var utf8 = new Utf8Buffer(text);
        NativeResult.Check(NativeMethods.SecretKeyFromPaserk(utf8.Bytes, utf8.Length, out var handle));
        return new SecretKey(handle);
    }

    /// <summary>The PASERK text of this key. It is the secret itself: store it as one, and never log it.</summary>
    /// <returns>The text, which starts with <c>kcb2.secret.</c></returns>
    public string ToPaserk() => NativeResult.RequiredText(NativeMethods.SecretKeyToPaserk(Handle));

    /// <summary>The key that verifies what this one signs.</summary>
    /// <returns>The public key, which the caller disposes.</returns>
    public PublicKey ToPublicKey()
    {
        using var access = Handle.Reading();
        NativeResult.Check(NativeMethods.SecretKeyPublicKey(Handle, out var handle));
        return new PublicKey(handle);
    }

    /// <summary>Wipes and releases the key. A key that is never disposed is released when it is collected.</summary>
    public void Dispose() => Handle.Dispose();
}
