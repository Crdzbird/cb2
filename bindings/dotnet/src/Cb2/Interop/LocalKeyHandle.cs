namespace Cb2.Interop;

/// <summary>Owns one cb2_local_key.</summary>
internal sealed class LocalKeyHandle : IdentifiedHandle
{
    protected override bool ReleaseHandle()
    {
        NativeMethods.LocalKeyFree(handle);
        return true;
    }
}
