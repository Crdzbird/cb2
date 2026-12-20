namespace Cb2.OAuth;

/// <summary>What the caller knows about a JWT.</summary>
public sealed record JwtChecks
{
    /// <summary>You checked the proof of a token tied to a client (DPoP or mutual TLS).</summary>
    public bool ProofChecked { get; init; }

    /// <summary>The nonce sent with the login an ID token is from.</summary>
    public string? Nonce { get; init; }

    /// <summary>The kind of token this has to be, when you know it.</summary>
    public JwtKind? Kind { get; init; }
}
