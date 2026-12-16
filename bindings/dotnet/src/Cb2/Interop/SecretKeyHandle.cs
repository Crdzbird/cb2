namespace Cb2.Interop;

/// <summary>Owns one cb2_secret_key.</summary>
internal sealed class SecretKeyHandle : IdentifiedHandle
{
    protected override bool ReleaseHandle()
    {
        NativeMethods.SecretKeyFree(handle);
        return true;
    }
}
