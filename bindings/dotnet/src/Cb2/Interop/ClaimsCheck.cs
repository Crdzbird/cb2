namespace Cb2.Interop;

/// <summary>What opening and verifying a claims token have in common: the token, the rules and their checks.</summary>
internal readonly ref struct ClaimsCheck
{
    public ClaimsCheck(string token, Rules rules)
    {
        ArgumentNullException.ThrowIfNull(token);
        ArgumentNullException.ThrowIfNull(rules);
        Rules = rules.ToUtf8();
        Token = new Utf8Buffer(token);
        Replay = new ReplayCalls(rules.Replay, rules.ProofReplay);
    }

    public Utf8Buffer Token { get; }

    public Utf8Buffer Rules { get; }

    public ReplayCalls Replay { get; }

    /// <summary>The claims a call with this code returned, or its verdict as an exception.</summary>
    public Claims Claims(int code, nint claims, nuint length)
    {
        NativeResult.Check(code, Replay.Failure);
        return Cb2.Claims.FromJson(NativeResult.Text(claims, length));
    }

    public void Dispose()
    {
        Token.Dispose();
        Rules.Dispose();
        Replay.Dispose();
    }
}
