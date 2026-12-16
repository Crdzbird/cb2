namespace Cb2.Interop;

/// <summary>Owns one cb2_claim_table.</summary>
internal sealed class ClaimTableHandle : NativeHandle
{
    /// <summary>The null handle, which the C library reads as no table.</summary>
    public static readonly ClaimTableHandle None = new();

    protected override bool ReleaseHandle()
    {
        NativeMethods.ClaimTableFree(handle);
        return true;
    }
}
