namespace Cb2.Tests;

public sealed class KeyTests
{
    [Fact]
    public void KeysGoThroughTheirTexts()
    {
        using var local = LocalKey.Generate();
        using var sameLocal = LocalKey.FromPaserk(local.ToPaserk());
        Assert.Equal(local.ToPaserkId(), sameLocal.ToPaserkId());
        using var signing = SecretKey.Generate();
        using var sameSigning = SecretKey.FromPaserk(signing.ToPaserk());
        using var verifying = sameSigning.ToPublicKey();
        using var sameVerifying = PublicKey.FromPaserk(verifying.ToPaserk());
        Assert.Equal(signing.KeyId, sameVerifying.KeyId);
        using var recipient = RecipientKey.Generate();
        using var sameRecipient = RecipientKey.FromPaserk(recipient.ToPaserk());
        using var sealing = sameRecipient.ToPublicKey();
        using var sameSealing = RecipientPublicKey.FromPaserk(sealing.ToPaserk());
        Assert.Equal(recipient.ToPaserkId(), sameSealing.ToPaserkId());
    }

    [Fact]
    public void AKeyIsWrappedAndSealed()
    {
        using var key = LocalKey.Generate();
        using var wrapping = LocalKey.Generate();
        var wrapped = KeyWrap.Wrap(key, wrapping);
        using var unwrapped = KeyWrap.Unwrap(wrapped, wrapping);
        Assert.Equal(key.ToPaserk(), unwrapped.ToPaserk());
        Sample.Refused(ErrorCode.Invalid, () => KeyWrap.Unwrap(wrapped, key));
        using var recipient = RecipientKey.Generate();
        using var sealing = recipient.ToPublicKey();
        using var unsealed = KeySeal.Unseal(KeySeal.Seal(key, sealing), recipient);
        Assert.Equal(key.ToPaserk(), unsealed.ToPaserk());
    }

    [Fact]
    public void ABadKeyIsRefused()
    {
        Assert.Throws<Cb2Exception>(() => LocalKey.FromBytes([1, 2, 3]));
        Assert.Throws<Cb2Exception>(() => LocalKey.FromPaserk("kcb2.local.nope"));
        Assert.Throws<Cb2Exception>(() => SecretKey.FromPaserk(""));
        Assert.Throws<Cb2Exception>(() => PublicKey.FromBytes([]));
        using var key = LocalKey.Generate();
        Sample.Refused(ErrorCode.Argument, () => key.KeyId = "a\nb");
        Assert.Equal(key.ToPaserkId(), key.KeyId);
    }

    [Fact]
    public void ADisposedKeyRefusesUse()
    {
        var key = LocalKey.Generate();
        key.Dispose();
        key.Dispose();
        Assert.Throws<ObjectDisposedException>(() => key.ToPaserk());
        Assert.Throws<ObjectDisposedException>(() => key.KeyId);
        Assert.Throws<ObjectDisposedException>(() => Token.Seal(key, Sample.Claims()));
    }

    [Fact]
    public void AKeyDisposedDuringACallLivesUntilItEnds()
    {
        var key = LocalKey.Generate();
        var token = Token.Seal(key, Sample.Claims());
        var rules = Sample.Rules with
        {
            Replay = _ =>
            {
                key.Dispose();
                return true;
            },
        };
        Assert.Equal("user-1", Token.Open(key, token, rules).Subject);
        Assert.Throws<ObjectDisposedException>(() => key.ToPaserk());
    }

    [Fact]
    public void ManyThreadsShareAKeyWhileItsIdChanges()
    {
        using var key = LocalKey.Generate();
        key.KeyId = "rotation-1";
        Parallel.For(0, 2000, i =>
        {
            if (i % 16 == 0)
                key.KeyId = "rotation-1";
            Assert.Equal("user-1", Token.Open(key, Token.Seal(key, Sample.Claims()), Sample.Rules).Subject);
        });
    }

    [Fact]
    public void NullIsRefused()
    {
        using var key = LocalKey.Generate();
        Assert.Throws<ArgumentNullException>(() => Token.Seal(key, null!));
        Assert.Throws<ArgumentNullException>(() => Token.Seal(null!, Sample.Claims()));
        Assert.Throws<ArgumentNullException>(() => Token.Open(key, null!, Sample.Rules));
        Assert.Throws<ArgumentNullException>(() => Token.Open(key, "", null!));
        Assert.Throws<ArgumentNullException>(() => LocalKey.FromPaserk(null!));
    }
}
