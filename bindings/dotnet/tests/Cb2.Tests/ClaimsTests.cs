namespace Cb2.Tests;

public sealed class ClaimsTests
{
    [Fact]
    public void ClaimsWriteTheJsonOfTheFormat()
    {
        var claims = new Claims
        {
            Issuer = "Compa\u00f1\u00eda",
            ExpiresAt = new DateTimeOffset(2030, 1, 2, 5, 4, 5, TimeSpan.FromHours(2)),
            ["level"] = 3,
        };
        Assert.Equal(
            "{\"iss\":\"Compa\u00f1\u00eda\",\"exp\":\"2030-01-02T03:04:05+00:00\",\"level\":3}", claims.ToJson());
    }

    [Theory]
    [InlineData("2030-01-02T03:04:05+00:00")]
    [InlineData("2030-01-02T03:04:05Z")]
    [InlineData("2030-01-02T05:04:05+02:00")]
    [InlineData("2030-01-02T03:04:05.000Z")]
    public void TimesAreReadInEveryFormOfTheFormat(string text)
    {
        var claims = Claims.FromJson($$"""{"exp":"{{text}}"}""");
        Assert.Equal(new DateTimeOffset(2030, 1, 2, 3, 4, 5, TimeSpan.Zero), claims.ExpiresAt);
    }

    [Fact]
    public void AClaimCanBeRemoved()
    {
        var claims = Sample.Claims();
        claims.Subject = null;
        claims.Fields.Remove("role");
        Assert.Null(claims.Subject);
        Assert.Null(claims["role"]);
        Assert.DoesNotContain("sub", claims.ToJson(), StringComparison.Ordinal);
    }

    [Fact]
    public void ClaimsFromTextAreCheckedWhenRead()
    {
        Sample.Refused(ErrorCode.ClaimsMalformed, () => _ = Claims.FromJson("nope").Issuer);
        Sample.Refused(ErrorCode.ClaimsMalformed, () => _ = Claims.FromJson("[]").Issuer);
        Sample.Refused(ErrorCode.ClaimsMalformed, () => _ = Claims.FromJson("{\"iss\":1}").Issuer);
        Sample.Refused(ErrorCode.ClaimsMalformed, () => _ = Claims.FromJson("{\"exp\":\"soon\"}").ExpiresAt);
    }

    [Fact]
    public void TheLibraryRefusesMalformedClaims()
    {
        using var key = LocalKey.Generate();
        Assert.Throws<Cb2Exception>(() => Token.Seal(key, Claims.FromJson("nope")));
        Assert.Throws<Cb2Exception>(() => Token.Seal(key, new Claims { ["exp"] = 1_700_000_000 }));
        Assert.Throws<Cb2Exception>(() => Token.Seal(key, new Claims { Issuer = "a\nb" }));
    }

    [Fact]
    public void LargeClaimsSurvive()
    {
        using var key = LocalKey.Generate();
        var claims = Sample.Claims();
        claims["note"] = new string('\u00f1', 4000);
        Assert.Equal(4000, ((string?)Token.Open(key, Token.Seal(key, claims), Sample.Rules)["note"])?.Length);
    }
}
