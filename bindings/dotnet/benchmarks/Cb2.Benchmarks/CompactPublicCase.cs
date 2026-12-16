namespace Cb2.Benchmarks;

internal sealed class CompactPublicCase : ITokenCase
{
    private readonly SecretKey _signing;
    private readonly PublicKey _verifying;

    public CompactPublicCase()
    {
        _signing = SecretKey.Generate();
        _verifying = _signing.ToPublicKey();
    }

    public string Issue() => Compact.Sign(_signing, Sample.Claims());

    public void Verify(string token) => Sample.Check(Compact.Verify(_verifying, token, Sample.Rules));

    public override string ToString() => "cb3.public";
}
