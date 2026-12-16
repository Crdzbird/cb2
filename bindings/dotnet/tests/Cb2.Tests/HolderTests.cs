namespace Cb2.Tests;

public sealed class HolderTests
{
    private static readonly HolderRequest Request = new("GET", Sample.Target);

    [Fact]
    public void AClientProvesItsSigningKey()
    {
        using var key = LocalKey.Generate();
        using var client = SecretKey.Generate();
        using var known = client.ToPublicKey();
        var token = Token.Seal(key, Sample.Claims(known.ToPaserk()));
        var proof = Holder.Prove(client, Request, token, issuedAt: Sample.Now);
        Assert.Equal("user-1", Open(key, token, proof, Request).Subject);
    }

    [Fact]
    public void AClientProvesItsProofKey()
    {
        using var key = LocalKey.Generate();
        using var proofKey = LocalKey.Generate();
        var token = Token.Seal(key, Sample.Claims(proofKey.ToPaserk()));
        var proof = Holder.Prove(proofKey, Request, token, issuedAt: Sample.Now);
        Assert.Equal("user-1", Open(key, token, proof, Request).Subject);
        Sample.Refused(ErrorCode.MissingProof, () => Token.Open(key, token, Sample.Rules));
        Token.Open(key, token, Sample.Rules with { IgnoreConfirmation = true });
        Sample.Refused(ErrorCode.ProofMismatch, () => Open(key, token, proof, Request with { Method = "POST" }));
        Sample.Refused(ErrorCode.ProofMismatch, () => Open(key, token, proof, Request with { Nonce = "n-1" }));
        using var stranger = LocalKey.Generate();
        var forged = Holder.Prove(stranger, Request, token, issuedAt: Sample.Now);
        Sample.Refused(ErrorCode.ProofInvalid, () => Open(key, token, forged, Request));
    }

    [Fact]
    public void AProofAnswersTheNonceOfTheServer()
    {
        using var key = LocalKey.Generate();
        using var proofKey = LocalKey.Generate();
        var token = Compact.Seal(key, Sample.Claims(proofKey.ToPaserk()));
        var asked = Request with { Nonce = "n-1" };
        var proof = Holder.Prove(proofKey, asked, token, issuedAt: Sample.Now);
        var rules = Sample.Rules with { Proof = proof, Request = asked, ProofReplay = _ => true };
        Assert.Equal("user-1", Compact.Open(key, token, rules).Subject);
        var other = rules with { Request = Request with { Nonce = "n-2" } };
        Sample.Refused(ErrorCode.ProofMismatch, () => Compact.Open(key, token, other));
    }

    [Fact]
    public void AProofIsFreshAndUsedOnce()
    {
        using var key = LocalKey.Generate();
        using var proofKey = LocalKey.Generate();
        var token = Token.Seal(key, Sample.Claims(proofKey.ToPaserk()));
        var proof = Holder.Prove(proofKey, Request, token, "p-1", Sample.Now, TimeSpan.FromSeconds(30));
        var seen = new HashSet<string>();
        var rules = Sample.Rules with { Proof = proof, Request = Request, ProofReplay = seen.Add };
        Token.Open(key, token, rules);
        Assert.Equal(["p-1"], seen);
        Sample.Refused(ErrorCode.ProofReplayed, () => Token.Open(key, token, rules));
        var late = rules with { Now = Sample.Now.AddSeconds(31), ProofReplay = _ => true };
        Sample.Refused(ErrorCode.ProofExpired, () => Token.Open(key, token, late));
        Sample.Refused(ErrorCode.RulesIncomplete, () => Token.Open(key, token, rules with { ProofReplay = null }));
    }

    [Fact]
    public void EveryProofHasItsOwnId()
    {
        using var key = LocalKey.Generate();
        using var proofKey = LocalKey.Generate();
        var token = Token.Seal(key, Sample.Claims(proofKey.ToPaserk()));
        var seen = new HashSet<string>();
        for (var i = 0; i < 10; i++)
        {
            var proof = Holder.Prove(proofKey, Request, token, issuedAt: Sample.Now);
            Token.Open(key, token, Sample.Rules with { Proof = proof, Request = Request, ProofReplay = seen.Add });
        }
        Assert.Equal(10, seen.Count);
    }

    private static Claims Open(LocalKey key, string token, string proof, HolderRequest request) =>
        Token.Open(key, token, Sample.Rules with { Proof = proof, Request = request, ProofReplay = _ => true });
}
