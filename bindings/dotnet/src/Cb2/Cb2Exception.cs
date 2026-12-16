using System.Diagnostics.CodeAnalysis;
using System.Runtime.InteropServices;
using Cb2.Interop;

namespace Cb2;

/// <summary>The library refused a token, a key or an argument. <see cref="Code"/> says why.</summary>
[SuppressMessage("Design", "CA1032", Justification = "Every refusal has a code.")]
public sealed class Cb2Exception : Exception
{
    /// <summary>A refusal for this reason.</summary>
    /// <param name="code">The reason.</param>
    /// <param name="innerException">What caused it, such as the exception of a replay check.</param>
    public Cb2Exception(ErrorCode code, Exception? innerException = null)
        : base($"cb2: {NameOf(code)}", innerException)
    {
        Code = code;
    }

    /// <summary>Why the library refused.</summary>
    public ErrorCode Code { get; }

    /// <summary>The name every cb2 binding uses for <see cref="Code"/>, such as <c>audience_mismatch</c>.</summary>
    public string CodeName => NameOf(Code);

    private static string NameOf(ErrorCode code) => Marshal.PtrToStringUTF8(NativeMethods.ErrorName((int)code))!;
}
