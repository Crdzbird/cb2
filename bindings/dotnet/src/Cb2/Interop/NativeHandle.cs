using System.Runtime.InteropServices;

namespace Cb2.Interop;

/// <summary>A handle of the C library, released once, even when its owner is never disposed.</summary>
internal abstract class NativeHandle : SafeHandle
{
    protected NativeHandle()
        : base(0, ownsHandle: true)
    {
    }

    public override bool IsInvalid => handle == 0;
}
