namespace Cb2.Tests;

public sealed class TokenTests
{
    [Fact]
    public void SealedClaimsComeBack()
    {
        using var key = LocalKey.Generate();
        var token = Token.Seal(key, Sample.Claims());
        Assert.StartsWith("cb2.local.", token, StringComparison.Ordinal);
        var claims = Token.Open(key, token, Sample.Rules);
        Assert.Equal("user-1", claims.Subject);
        Assert.Equal("admin", (string?)claims["role"]);
        Assert.Equal(Sample.Now.AddMinutes(15), claims.ExpiresAt);
    }

    [Fact]
    public void SignedClaimsComeBack()
    {
        using var signing = SecretKey.Generate();
        using var verifying = signing.ToPublicKey();
        var token = Token.Sign(signing, Sample.Claims());
        Assert.StartsWith("cb2.public.", token, StringComparison.Ordinal);
        Assert.Equal("user-1", Token.Verify(verifying, token, Sample.Rules).Subject);
        using var stranger = SecretKey.Generate();
        using var other = stranger.ToPublicKey();
        Sample.Refused(ErrorCode.Invalid, () => Token.Verify(other, token, Sample.Rules));
    }

    [Fact]
    public void TheImplicitAssertionMustMatch()
    {
        using var key = LocalKey.Generate();
        var token = Token.Seal(key, Sample.Claims(), "tenant-1"u8);
        Token.Open(key, token, Sample.Rules, "tenant-1"u8);
        Sample.Refused(ErrorCode.Invalid, () => Token.Open(key, token, Sample.Rules, "tenant-2"u8));
        Sample.Refused(ErrorCode.Invalid, () => Token.Open(key, token, Sample.Rules));
    }

    [Fact]
    public void ATokenNamesItsKey()
    {
        using var key = LocalKey.Generate();
        Assert.Equal(key.ToPaserkId(), Token.PeekKeyId(Token.Seal(key, Sample.Claims())));
        key.KeyId = "rotation-1";
        Assert.Equal("rotation-1", Token.PeekKeyId(Token.Seal(key, Sample.Claims())));
        key.KeyId = null;
        Assert.Null(Token.PeekKeyId(Token.Seal(key, Sample.Claims())));
        Assert.Null(Token.PeekKeyId("nonsense"));
    }

    [Fact]
    public void AReplayIsRefused()
    {
        using var key = LocalKey.Generate();
        var token = Token.Seal(key, Sample.Claims());
        var seen = new HashSet<string>();
        var rules = Sample.Rules with { Replay = seen.Add };
        Token.Open(key, token, rules);
        Assert.Equal(["id-1"], seen);
        Sample.Refused(ErrorCode.Replayed, () => Token.Open(key, token, rules));
    }

    [Fact]
    public void AReplayCheckThatThrowsRefusesTheToken()
    {
        using var key = LocalKey.Generate();
        var token = Token.Seal(key, Sample.Claims());
        var down = new InvalidOperationException("the store is down");
        var rules = Sample.Rules with { Replay = _ => throw down };
        Assert.Same(down, Sample.Refused(ErrorCode.Replayed, () => Token.Open(key, token, rules)).InnerException);
    }

    [Fact]
    public void AReplayCheckMayOpenAnotherToken()
    {
        using var key = LocalKey.Generate();
        var token = Token.Seal(key, Sample.Claims());
        var inner = Sample.Rules with { Replay = id => id == "id-1" };
        var rules = Sample.Rules with { Replay = id => Token.Open(key, token, inner).Id == id };
        Assert.Equal("id-1", Token.Open(key, token, rules).Id);
    }
}
