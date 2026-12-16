namespace Cb2.Tests;

public sealed class CompactTests
{
    [Fact]
    public void TheSameClaimsInAShorterToken()
    {
        using var key = LocalKey.Generate();
        var full = Token.Seal(key, Sample.Claims());
        var compact = Compact.Seal(key, Sample.Claims());
        Assert.StartsWith("cb3.local.", compact, StringComparison.Ordinal);
        Assert.True(compact.Length < full.Length * 2 / 3);
        Assert.Equal(
            Token.Open(key, full, Sample.Rules).ToJson(), Compact.Open(key, compact, Sample.Rules).ToJson());
        Sample.Refused(ErrorCode.Invalid, () => Token.Open(key, compact, Sample.Rules));
        Sample.Refused(ErrorCode.Invalid, () => Compact.Open(key, full, Sample.Rules));
    }

    [Fact]
    public void SignedCompactTokens()
    {
        using var signing = SecretKey.Generate();
        using var verifying = signing.ToPublicKey();
        var token = Compact.Sign(signing, Sample.Claims());
        Assert.StartsWith("cb3.public.", token, StringComparison.Ordinal);
        Assert.Equal("user-1", Compact.Verify(verifying, token, Sample.Rules).Subject);
    }

    [Fact]
    public void ATokenNamesTheDigestOfItsKey()
    {
        using var key = LocalKey.Generate();
        var digest = Compact.PeekKeyDigest(Compact.Seal(key, Sample.Claims()));
        Assert.Equal(Compact.KeyDigestBytes, digest!.Length);
        Assert.Equal(Compact.KeyDigest(key.KeyId!), digest);
        Assert.Null(Compact.PeekKeyDigest(Token.Seal(key, Sample.Claims())));
        key.KeyId = null;
        Assert.Null(Compact.PeekKeyDigest(Compact.Seal(key, Sample.Claims())));
    }

    [Fact]
    public void AClaimTableMakesTheTokenShorter()
    {
        using var key = LocalKey.Generate();
        using var table = new ClaimTable(Sample.Issuer, "api");
        var claims = Sample.Claims();
        var token = Compact.Seal(key, claims, table: table);
        Assert.True(token.Length < Compact.Seal(key, claims).Length);
        Assert.Equal(Sample.Issuer, Compact.Open(key, token, Sample.Rules, table: table).Issuer);
        Sample.Refused(ErrorCode.Invalid, () => Compact.Open(key, token, Sample.Rules));
        using var other = new ClaimTable("api", Sample.Issuer);
        Sample.Refused(ErrorCode.Invalid, () => Compact.Open(key, token, Sample.Rules, table: other));
    }

    [Fact]
    public void SignedTokensTakeATableToo()
    {
        using var signing = SecretKey.Generate();
        using var verifying = signing.ToPublicKey();
        using var table = new ClaimTable(Sample.Issuer, "api");
        var token = Compact.Sign(signing, Sample.Claims(), "tenant"u8, table);
        Assert.Equal("api", Compact.Verify(verifying, token, Sample.Rules, "tenant"u8, table).Audience);
    }

    [Fact]
    public void ATableChecksItsEntries()
    {
        Sample.Refused(ErrorCode.Argument, () => _ = new ClaimTable());
        Sample.Refused(ErrorCode.Argument, () => _ = new ClaimTable("api", "api"));
        Sample.Refused(ErrorCode.Argument, () => _ = new ClaimTable(""));
        using var table = new ClaimTable("a", "b");
        Assert.Equal(["a", "b"], table.Entries);
        table.Dispose();
        Assert.Throws<ObjectDisposedException>(table.Digest);
    }
}
