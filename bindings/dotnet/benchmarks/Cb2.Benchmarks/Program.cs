using BenchmarkDotNet.Running;
using Cb2.Benchmarks;

foreach (var kind in TokenBenchmarks.Cases)
{
    var token = kind.Issue();
    kind.Verify(token);
    Console.WriteLine($"{kind,-28} {token.Length} bytes");
}
BenchmarkRunner.Run<TokenBenchmarks>(args: args);
