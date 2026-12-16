namespace Cb2.Benchmarks;

internal sealed class CompactLocalCase(bool withTable) : ITokenCase
{
    private readonly LocalKey _key = LocalKey.Generate();
    private readonly ClaimTable? _table = withTable ? new ClaimTable(Sample.Issuer, Sample.Audience) : null;

    public string Issue() => Compact.Seal(_key, Sample.Claims(), table: _table);

    public void Verify(string token) => Sample.Check(Compact.Open(_key, token, Sample.Rules, table: _table));

    public override string ToString() => _table is null ? "cb3.local" : "cb3.local, claim table";
}
