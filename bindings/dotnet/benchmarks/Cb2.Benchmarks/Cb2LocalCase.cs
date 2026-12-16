namespace Cb2.Benchmarks;

internal sealed class Cb2LocalCase : ITokenCase
{
    private readonly LocalKey _key = LocalKey.Generate();

    public string Issue() => Token.Seal(_key, Sample.Claims());

    public void Verify(string token) => Sample.Check(Token.Open(_key, token, Sample.Rules));

    public override string ToString() => "cb2.local";
}
