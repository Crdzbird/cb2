namespace Cb2.Interop;

/// <summary>Owns one cb2_public_key.</summary>
internal sealed class PublicKeyHandle : IdentifiedHandle
{
    protected override bool ReleaseHandle()
    {
        NativeMethods.PublicKeyFree(handle);
        return true;
    }
}
