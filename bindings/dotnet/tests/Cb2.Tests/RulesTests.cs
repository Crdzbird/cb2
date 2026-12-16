namespace Cb2.Tests;

public sealed class RulesTests : IDisposable
{
    private readonly LocalKey _key = LocalKey.Generate();

    public void Dispose() => _key.Dispose();

    [Fact]
    public void RulesMustNameAnIssuerAndAnAudience()
    {
        Refused(ErrorCode.RulesIncomplete, new Rules { Now = Sample.Now });
        Open(new Rules { Now = Sample.Now, AllowAnyIssuer = true, AllowAnyAudience = true });
    }

    [Fact]
    public void EachRuleHasItsVerdict()
    {
        Refused(ErrorCode.IssuerMismatch, Sample.Rules with { Issuer = "https://other.example" });
        Refused(ErrorCode.AudienceMismatch, Sample.Rules with { Audience = "web" });
        Refused(ErrorCode.SubjectMismatch, Sample.Rules with { Subject = "user-2" });
        Refused(ErrorCode.Expired, Sample.Rules with { Now = Sample.Now.AddMinutes(15) });
        Refused(ErrorCode.IssuedInFuture, Sample.Rules with { Now = Sample.Now.AddSeconds(-1) });
        Refused(ErrorCode.LifetimeExceeded, Sample.Rules with { MaxLifetime = TimeSpan.FromMinutes(5) });
        Refused(ErrorCode.TooLarge, Sample.Rules with { MaxTokenBytes = 64 });
        Refused(ErrorCode.Replayed, Sample.Rules with { SeenIds = ["id-1"] });
        Refused(ErrorCode.MissingCnf, Sample.Rules with { RequireConfirmation = true });
    }

    [Fact]
    public void TheClockMayBeOffByTheSkew()
    {
        var late = Sample.Rules with { Now = Sample.Now.AddMinutes(15) };
        Open(late with { ClockSkew = TimeSpan.FromSeconds(1) });
    }

    [Fact]
    public void AnUnusableRuleIsRefused()
    {
        Refused(ErrorCode.Argument, Sample.Rules with { ClockSkew = TimeSpan.FromMilliseconds(1500) });
        Refused(ErrorCode.Argument, Sample.Rules with { ClockSkew = TimeSpan.FromSeconds(-1) });
        Refused(ErrorCode.Argument, Sample.Rules with { MaxTokenBytes = -1 });
    }

    [Fact]
    public void WithoutATimeTheClockDecides()
    {
        var claims = Sample.Claims();
        claims.ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(1);
        Token.Open(_key, Token.Seal(_key, claims), Sample.Rules with { Now = null });
        Refused(ErrorCode.Expired, Sample.Rules with { Now = null });
    }

    [Fact]
    public void RulesDoNotPrintTheProof()
    {
        Assert.Equal("Rules", (Sample.Rules with { Proof = "cb2.holder-local.secret" }).ToString());
    }

    private void Open(Rules rules) => Token.Open(_key, Token.Seal(_key, Sample.Claims()), rules);

    private void Refused(ErrorCode code, Rules rules) => Sample.Refused(code, () => Open(rules));
}
