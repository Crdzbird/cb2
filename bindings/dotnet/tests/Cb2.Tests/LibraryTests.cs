namespace Cb2.Tests;

public sealed class LibraryTests
{
    [Fact]
    public void ThePackageAndItsEngineHaveOneVersion()
    {
        var package = typeof(Cb2Library).Assembly.GetName().Version!;
        Assert.Equal(package.ToString(3), Cb2Library.Version);
        Assert.True(Cb2Library.HasPublic);
        Assert.True(Cb2Library.HasSeal);
    }

    [Fact]
    public void EveryCodeHasAName()
    {
        var names = Enum.GetValues<ErrorCode>().Select(code => new Cb2Exception(code).CodeName).ToArray();
        Assert.Equal(24, names.Distinct().Count());
        Assert.DoesNotContain("unknown", names);
        Assert.Equal("cb2: audience_mismatch", new Cb2Exception(ErrorCode.AudienceMismatch).Message);
    }
}
