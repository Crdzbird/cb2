using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;

namespace Cb2.Interop;

/// <summary>The replay checks of one call, as the C library calls them back.</summary>
internal sealed unsafe class ReplayCalls(ReplayCheck? token, ReplayCheck? proof) : IDisposable
{
    private readonly ReplayCheck? _token = token;
    private readonly ReplayCheck? _proof = proof;
    private GCHandle _self;

    /// <summary>What a check threw. An id whose check throws is refused.</summary>
    public Exception? Failure { get; private set; }

    public delegate* unmanaged[Cdecl]<nint, byte*, nuint, int> Token => _token is null ? null : &OnToken;

    public delegate* unmanaged[Cdecl]<nint, byte*, nuint, int> Proof => _proof is null ? null : &OnProof;

    public nint User
    {
        get
        {
            if (_token is null && _proof is null)
                return 0;
            if (!_self.IsAllocated)
                _self = GCHandle.Alloc(this);
            return GCHandle.ToIntPtr(_self);
        }
    }

    public void Dispose()
    {
        if (_self.IsAllocated)
            _self.Free();
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static int OnToken(nint user, byte* id, nuint length)
    {
        var calls = Of(user);
        return calls.Ask(calls._token!, id, length);
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static int OnProof(nint user, byte* id, nuint length)
    {
        var calls = Of(user);
        return calls.Ask(calls._proof!, id, length);
    }

    private static ReplayCalls Of(nint user) => (ReplayCalls)GCHandle.FromIntPtr(user).Target!;

    [SuppressMessage("Design", "CA1031", Justification = "No exception may cross the C library; Failure carries it.")]
    private int Ask(ReplayCheck check, byte* id, nuint length)
    {
        try
        {
            return check(Encoding.UTF8.GetString(id, checked((int)length))) ? 1 : 0;
        }
        catch (Exception failure)
        {
            Failure = failure;
            return 0;
        }
    }
}
