using System.Runtime.InteropServices;
using Cb2.Interop;

namespace Cb2;

/// <summary>What the native library in this package offers.</summary>
public static class Cb2Library
{
    /// <summary>The version of the native library, such as <c>0.5.0</c>.</summary>
    public static string Version => Marshal.PtrToStringUTF8(NativeMethods.Version())!;

    /// <summary>Whether signed tokens are available. They are, in the library this package carries.</summary>
    public static bool HasPublic => NativeMethods.HasPublic() != 0;

    /// <summary>
    /// Whether sealing a key to a recipient is available. It is, in the library this package carries.
    /// </summary>
    public static bool HasSeal => NativeMethods.HasSeal() != 0;
}
