namespace Cb2.Benchmarks;

/// <summary>One way to issue and verify the sample claims.</summary>
public interface ITokenCase
{
    /// <summary>A token with the sample claims.</summary>
    string Issue();

    /// <summary>Checks a token, and throws when it is refused or the claims are not the sample.</summary>
    void Verify(string token);
}
