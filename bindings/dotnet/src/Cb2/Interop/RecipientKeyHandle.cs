namespace Cb2.Interop;

/// <summary>Owns one cb2_recipient_key.</summary>
internal sealed class RecipientKeyHandle : NativeHandle
{
    protected override bool ReleaseHandle()
    {
        NativeMethods.RecipientKeyFree(handle);
        return true;
    }
}
