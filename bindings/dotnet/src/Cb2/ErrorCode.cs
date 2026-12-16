using System.Diagnostics.CodeAnalysis;

namespace Cb2;

/// <summary>Why the library refused, with the same values as the C library and every other binding.</summary>
[SuppressMessage("Design", "CA1008", Justification = "0 is success, which is never an error code.")]
public enum ErrorCode
{
    /// <summary>The token or key text is not authentic or not well formed; nothing in it can be trusted.</summary>
    Invalid = 1,

    /// <summary>The token is longer than the rules allow.</summary>
    TooLarge = 2,

    /// <summary>An argument is not one the library takes.</summary>
    Argument = 3,

    /// <summary>The rules name no issuer or audience and do not say that any is accepted.</summary>
    RulesIncomplete = 4,

    /// <summary>The library failed, for example for lack of memory.</summary>
    Internal = 5,

    /// <summary>The build does not carry this feature.</summary>
    Unavailable = 6,

    /// <summary>The claims are not a JSON object the format allows.</summary>
    ClaimsMalformed = 7,

    /// <summary>The token carries no expiry and the rules require one.</summary>
    MissingExp = 8,

    /// <summary>The token has expired.</summary>
    Expired = 9,

    /// <summary>The token is not valid yet.</summary>
    NotYetValid = 10,

    /// <summary>The token says it was issued in the future.</summary>
    IssuedInFuture = 11,

    /// <summary>The token lives longer than the rules allow.</summary>
    LifetimeExceeded = 12,

    /// <summary>The token is from another issuer.</summary>
    IssuerMismatch = 13,

    /// <summary>The token is for another audience.</summary>
    AudienceMismatch = 14,

    /// <summary>The token is about another subject.</summary>
    SubjectMismatch = 15,

    /// <summary>The token carries no id and the rules check for replays.</summary>
    MissingJti = 16,

    /// <summary>The replay check refused the token id.</summary>
    Replayed = 17,

    /// <summary>The token is not bound to a holder and the rules require it.</summary>
    MissingCnf = 18,

    /// <summary>The token is bound to a holder and no proof came with it.</summary>
    MissingProof = 19,

    /// <summary>The holder proof is not authentic.</summary>
    ProofInvalid = 20,

    /// <summary>The holder proof does not carry what it must.</summary>
    ProofMalformed = 21,

    /// <summary>The holder proof is no longer fresh.</summary>
    ProofExpired = 22,

    /// <summary>The holder proof is for another request or another token.</summary>
    ProofMismatch = 23,

    /// <summary>The proof replay check refused the proof id.</summary>
    ProofReplayed = 24,
}
