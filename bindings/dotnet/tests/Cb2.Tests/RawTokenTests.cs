namespace Cb2.Tests;

public sealed class RawTokenTests
{
    [Fact]
    public void AnyBytesGoThrough()
    {
        using var key = LocalKey.Generate();
        byte[] message = [0, 255, 10, 0];
        var token = RawToken.Seal(key, message, "footer"u8, "bound"u8);
        Assert.Equal(message, RawToken.Open(key, token, "footer"u8, "bound"u8));
        Sample.Refused(ErrorCode.Invalid, () => RawToken.Open(key, token, "other"u8, "bound"u8));
        Assert.Empty(RawToken.Open(key, RawToken.Seal(key, [])));
        Sample.Refused(ErrorCode.TooLarge, () => RawToken.Open(key, token, "footer"u8, "bound"u8, 16));
    }

    [Fact]
    public void AnySignedBytesGoThrough()
    {
        using var signing = SecretKey.Generate();
        using var verifying = signing.ToPublicKey();
        var token = RawToken.Sign(signing, "message"u8, "footer"u8);
        Assert.Equal("message"u8.ToArray(), RawToken.Verify(verifying, token, "footer"u8));
        Sample.Refused(ErrorCode.Invalid, () => RawToken.Verify(verifying, token));
    }

    [Fact]
    public void ATokenOfAnyTextIsAVerdict()
    {
        using var key = LocalKey.Generate();
        foreach (var text in new[] { "", "cb2.local.", "\ud800", new string('a', 10_000) })
            Sample.Refused(ErrorCode.Invalid, () => RawToken.Open(key, text));
    }
}
