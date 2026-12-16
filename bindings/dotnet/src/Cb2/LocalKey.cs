using Cb2.Interop;

namespace Cb2;

/// <summary>
/// The key of shared-key tokens: whoever holds it can make and open them. It also wraps other keys, and proves who
/// holds a token. Any number of threads may use one key at once.
/// </summary>
public sealed class LocalKey : IDisposable
{
    internal LocalKey(LocalKeyHandle handle)
    {
        Handle = handle;
    }

    internal LocalKeyHandle Handle { get; }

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
            return NativeResult.Text(NativeMethods.LocalKeyKeyId(Handle));
        }

        set
        {
            using var access = Handle.Changing();
            if (value is null)
            {
                NativeMethods.LocalKeyClearKeyId(Handle);
                return;
            }
            using var id = new Utf8Buffer(value);
            NativeResult.Check(NativeMethods.LocalKeySetKeyId(Handle, id.Bytes, id.Length));
        }
    }

    /// <summary>A new random shared key.</summary>
    /// <returns>The shared key, which the caller disposes.</returns>
    public static LocalKey Generate()
    {
        NativeResult.Check(NativeMethods.LocalKeyGenerate(out var handle));
        return new LocalKey(handle);
    }

    /// <summary>A shared key from its bytes, which are copied.</summary>
    /// <param name="bytes">The bytes of the key.</param>
    /// <returns>The shared key, which the caller disposes.</returns>
    /// <exception cref="Cb2Exception">The bytes are not a shared key.</exception>
    public static LocalKey FromBytes(ReadOnlySpan<byte> bytes)
    {
        NativeResult.Check(NativeMethods.LocalKeyFromBytes(bytes, (nuint)bytes.Length, out var handle));
        return new LocalKey(handle);
    }

    /// <summary>A shared key from its PASERK text, which starts with <c>kcb2.local.</c></summary>
    /// <param name="text">The PASERK text.</param>
    /// <returns>The shared key, which the caller disposes.</returns>
    /// <exception cref="Cb2Exception">The text is not a shared key.</exception>
    public static LocalKey FromPaserk(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        using var utf8 = new Utf8Buffer(text);
        NativeResult.Check(NativeMethods.LocalKeyFromPaserk(utf8.Bytes, utf8.Length, out var handle));
        return new LocalKey(handle);
    }

    /// <summary>The PASERK text of this key. It is the secret itself: store it as one, and never log it.</summary>
    /// <returns>The text, which starts with <c>kcb2.local.</c></returns>
    public string ToPaserk() => NativeResult.RequiredText(NativeMethods.LocalKeyToPaserk(Handle));

    /// <summary>The PASERK id of this key, a digest that names it and may be public.</summary>
    /// <returns>The id, which starts with <c>kcb2.lid.</c></returns>
    public string ToPaserkId() => NativeResult.RequiredText(NativeMethods.LocalKeyPaserkId(Handle));

    /// <summary>Wipes and releases the key. A key that is never disposed is released when it is collected.</summary>
    public void Dispose() => Handle.Dispose();
}
