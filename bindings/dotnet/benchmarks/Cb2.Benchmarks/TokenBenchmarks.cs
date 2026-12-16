using BenchmarkDotNet.Attributes;

namespace Cb2.Benchmarks;

/// <summary>The same claims with every library, each checking expiry, issuer and audience.</summary>
[MemoryDiagnoser]
public class TokenBenchmarks
{
    private string _token = "";

    public static IEnumerable<ITokenCase> Cases { get; } =
    [
        new Cb2LocalCase(),
        new CompactLocalCase(withTable: false),
        new CompactLocalCase(withTable: true),
        JwtCase.Hs256(),
        new PasetoLocalCase(),
        new Cb2PublicCase(),
        new CompactPublicCase(),
        JwtCase.Es256(),
        new PasetoPublicCase(),
    ];

    [ParamsSource(nameof(Cases))]
    public ITokenCase Case { get; set; } = null!;

    [GlobalSetup]
    public void Prepare() => _token = Case.Issue();

    [Benchmark]
    public string Issue() => Case.Issue();

    [Benchmark]
    public void Verify() => Case.Verify(_token);
}
