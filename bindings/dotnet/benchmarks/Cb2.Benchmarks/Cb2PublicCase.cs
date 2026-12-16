namespace Cb2.Benchmarks;

internal sealed class Cb2PublicCase : ITokenCase
{
    private readonly SecretKey _signing;
    private readonly PublicKey _verifying;

    public Cb2PublicCase()
    {
        _signing = SecretKey.Generate();
        _verifying = _signing.ToPublicKey();
    }

    public string Issue() => Token.Sign(_signing, Sample.Claims());

    public void Verify(string token) => Sample.Check(Token.Verify(_verifying, token, Sample.Rules));

    public override string ToString() => "cb2.public";
}
