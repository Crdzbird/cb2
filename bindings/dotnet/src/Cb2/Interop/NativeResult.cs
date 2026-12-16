using System.Runtime.InteropServices;

namespace Cb2.Interop;

/// <summary>Turns what the C library returns into .NET values, and wipes and releases the original.</summary>
internal static unsafe class NativeResult
{
    public static void Check(int code, Exception? cause = null)
    {
        if (code != 0)
            throw new Cb2Exception((ErrorCode)code, cause);
    }

    public static string Text(nint text, nuint length)
    {
        try
        {
            return Marshal.PtrToStringUTF8(text, checked((int)length));
        }
        finally
        {
            NativeMethods.FreeWiped(text, length);
        }
    }

    public static string? Text(nint text) =>
        text == 0 ? null : Text(text, (nuint)MemoryMarshal.CreateReadOnlySpanFromNullTerminated((byte*)text).Length);

    /// <summary>A text the library always has; without one it ran out of memory.</summary>
    public static string RequiredText(nint text) => Text(text) ?? throw new Cb2Exception(ErrorCode.Internal);

    public static byte[] Bytes(nint bytes, nuint length)
    {
        try
        {
            return new ReadOnlySpan<byte>((void*)bytes, checked((int)length)).ToArray();
        }
        finally
        {
            NativeMethods.FreeWiped(bytes, length);
        }
    }
}
