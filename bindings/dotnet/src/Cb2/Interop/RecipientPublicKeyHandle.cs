namespace Cb2.Interop;

/// <summary>Owns one cb2_recipient_public_key.</summary>
internal sealed class RecipientPublicKeyHandle : NativeHandle
{
    protected override bool ReleaseHandle()
    {
        NativeMethods.RecipientPublicKeyFree(handle);
        return true;
    }
}
