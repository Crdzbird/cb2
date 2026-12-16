using System.Text;
using System.Text.Json.Nodes;

namespace Cb2.Tests;

/// <summary>The committed vectors, which the C++ library made and every implementation must agree with.</summary>
public sealed class VectorTests
{
    [Fact]
    public void ClaimsTokens()
    {
        foreach (var test in Vectors.Load("claims")["tests"]!.AsArray())
        {
            var verdict = Vectors.Verdict(() =>
            {
                var claims = Open(test!);
                Assert.Equal(test!.OptionalText("payload-canonical") ?? test!.Text("payload"), claims.ToJson());
            });
            Assert.Equal((test!.Text("name"), test!.Text("expect")), (test!.Text("name"), verdict));
        }
    }

    [Fact]
    public void HolderProofs()
    {
        var vectors = Vectors.Load("proofs");
        foreach (var test in vectors["tests"]!.AsArray())
        {
            var access = vectors["access-tokens"]![test!.Text("access-token")]!;
            var verdict = Vectors.Verdict(() => OpenBound(access, test!, vectors));
            Assert.Equal((test!.Text("name"), test!.Text("expect")), (test!.Text("name"), verdict));
        }
    }

    [Fact]
    public void RequestTargets()
    {
        foreach (var test in Vectors.Load("proofs")["normalisation"]!.AsArray())
        {
            if (test!.OptionalText("output") is { } output)
                Assert.Equal(output, Holder.NormalizeTarget(test!.Text("input")));
            else
                Sample.Refused(ErrorCode.Argument, () => Holder.NormalizeTarget(test!.Text("input")));
        }
    }

    [Fact]
    public void CompactTokens()
    {
        var vectors = Vectors.Load("cb3");
        foreach (var test in vectors["opens"]!.AsArray().Concat(vectors["table"]!["opens"]!.AsArray()))
        {
            using var key = LocalKey.FromBytes(vectors.Bytes("open-key"));
            key.KeyId = test!.OptionalText("verifier-key-id") ?? key.KeyId;
            using var table = test!.Texts("table") is { } entries ? new ClaimTable(entries) : null;
            var bound = Encoding.UTF8.GetBytes(test!.OptionalText("implicit-assertion") ?? "");
            var rules = test!["rules"]!.Rules();
            var verdict = Vectors.Verdict(() => Compact.Open(key, test!.Text("token"), rules, bound, table));
            Assert.Equal((test!.Text("name"), test!.Text("expect")), (test!.Text("name"), verdict));
        }
    }

    [Fact]
    public void CompactSignedTokens()
    {
        foreach (var test in Vectors.Load("cb3")["public"]!.AsArray())
        {
            using var key = PublicKey.FromBytes(test!.Bytes("public-key"));
            var rules = new Rules
            {
                AllowAnyAudience = true,
                AllowAnyIssuer = true,
                RequireExpiry = false,
                IgnoreConfirmation = true,
                Now = Sample.Now,
            };
            var bound = Encoding.UTF8.GetBytes(test!.Text("implicit-assertion"));
            var claims = Compact.Verify(key, test!.Text("token"), rules, bound);
            Assert.Equal(test!.Text("claims"), claims.ToJson());
        }
    }

    [Fact]
    public void CompactProfile()
    {
        using var key = LocalKey.Generate();
        foreach (var test in Vectors.Load("cb3")["refused"]!.AsArray())
            Sample.Refused(ErrorCode.Argument, () => Compact.Seal(key, Claims.FromJson(test!.Text("claims"))));
    }

    [Fact]
    public void ClaimTables()
    {
        foreach (var test in Vectors.Load("cb3")["table"]!["digests"]!.AsArray())
        {
            using var table = new ClaimTable(test!.Texts("entries")!);
            Assert.Equal(test!.Bytes("digest"), table.Digest());
        }
    }

    [Fact]
    public void RawTokens()
    {
        foreach (var test in Vectors.Load("cb2_local")["tests"]!.AsArray())
            CheckRaw(test!, (token, footer, bound) =>
            {
                using var key = LocalKey.FromBytes(test!.Bytes("key"));
                return RawToken.Open(key, token, footer, bound);
            });
        foreach (var test in Vectors.Load("cb2_public")["tests"]!.AsArray())
            CheckRaw(test!, (token, footer, bound) =>
            {
                using var key = PublicKey.FromBytes(test!.Bytes("public-key"));
                return RawToken.Verify(key, token, footer, bound);
            });
    }

    [Fact]
    public void EveryTamperedTokenIsRefused()
    {
        var tamper = Vectors.Load("cb2_local")["tamper"]!;
        using var key = LocalKey.FromBytes(tamper.Bytes("key"));
        var footer = Encoding.UTF8.GetBytes(tamper.Text("footer"));
        var bound = Encoding.UTF8.GetBytes(tamper.Text("implicit-assertion"));
        RawToken.Open(key, tamper.Text("token"), footer, bound);
        foreach (var test in tamper["cases"]!.AsArray())
            Sample.Refused(ErrorCode.Invalid, () => RawToken.Open(key, test!.Text("token"), footer, bound));
    }

    [Fact]
    public void KeyTexts()
    {
        var vectors = Vectors.Load("paserk");
        using var local = LocalKey.FromBytes(vectors["local"]!.Bytes("key"));
        Assert.Equal(vectors["local"]!.Text("kcb2.local"), local.ToPaserk());
        Assert.Equal(vectors["local"]!.Text("kcb2.lid"), local.ToPaserkId());
        using var wrapping = LocalKey.FromBytes(vectors["local-wrap"]!.Bytes("wrapping-key"));
        using var unwrapped = KeyWrap.Unwrap(vectors["local-wrap"]!.Text("kcb2.local-wrap"), wrapping);
        Assert.Equal(local.ToPaserk(), unwrapped.ToPaserk());
        using var verifying = PublicKey.FromBytes(vectors["public"]!.Bytes("public-key"));
        Assert.Equal(vectors["public"]!.Text("kcb2.public"), verifying.ToPaserk());
        Assert.Equal(vectors["public"]!.Text("kcb2.pid"), verifying.ToPaserkId());
    }

    [Fact]
    public void SealedKeys()
    {
        var vectors = Vectors.Load("seal");
        using var recipient = RecipientKey.FromBytes(vectors["recipient"]!.Bytes("secret"));
        using var sealing = recipient.ToPublicKey();
        Assert.Equal(vectors["recipient"]!.Text("kcb2.recipient-secret"), recipient.ToPaserk());
        Assert.Equal(vectors["recipient"]!.Text("kcb2.recipient"), sealing.ToPaserk());
        Assert.Equal(vectors["recipient"]!.Text("kcb2.rid"), sealing.ToPaserkId());
        using var key = KeySeal.Unseal(vectors["sealed"]!.Text("kcb2.seal"), recipient);
        using var expected = LocalKey.FromBytes(vectors["sealed"]!.Bytes("key"));
        Assert.Equal(expected.ToPaserk(), key.ToPaserk());
        foreach (var test in vectors["failures"]!.AsArray())
        {
            using var other = RecipientKey.FromBytes(test!.Bytes("recipient-secret"));
            Assert.Throws<Cb2Exception>(() => KeySeal.Unseal(test!.Text("kcb2.seal"), other));
        }
    }

    [Fact]
    public void WeakAndBrokenKeysAreRefused()
    {
        foreach (var test in Vectors.Load("cb2_local")["weak-keys"]!.AsArray())
            Sample.Refused(ErrorCode.Argument, () => LocalKey.FromBytes(test!.Bytes("key")));
        foreach (var test in Vectors.Load("cb2_public")["rejected-secret-keys"]!.AsArray())
            Sample.Refused(ErrorCode.Argument, () => SecretKey.FromBytes(test!.Bytes("secret-key")));
    }

    private static Claims Open(JsonNode test)
    {
        var bound = Encoding.UTF8.GetBytes(test.OptionalText("implicit-assertion") ?? "");
        var rules = test["rules"]!.Rules();
        if (test.Text("purpose") == "local")
        {
            using var key = LocalKey.FromBytes(test.Bytes("key"));
            key.KeyId = test.OptionalText("verifier-key-id") ?? test.OptionalText("key-id") ?? key.KeyId;
            return Token.Open(key, test.Text("token"), rules, bound);
        }
        using var verifying = PublicKey.FromBytes(test.Bytes("public-key"));
        verifying.KeyId = test.OptionalText("verifier-key-id") ?? verifying.KeyId;
        return Token.Verify(verifying, test.Text("token"), rules, bound);
    }

    private static Claims OpenBound(JsonNode access, JsonNode test, JsonNode vectors)
    {
        var request = test["request"];
        var proof = test.Text("proof");
        var checks = test["rules"]!;
        var rules = new Rules
        {
            Issuer = vectors.Text("issuer"),
            Audience = vectors.Text("audience"),
            Now = DateTimeOffset.FromUnixTimeSeconds(checks["now"]!.GetValue<long>()),
            ClockSkew = checks.Seconds("clock-skew"),
            ProofLifetime = checks.Seconds("proof-lifetime"),
            SeenProofIds = checks.Texts("seen-jti"),
            RequireConfirmation = checks.Flag("require-cnf"),
            IgnoreConfirmation = checks.Flag("ignore-cnf"),
            Proof = proof.Length == 0 ? null : proof,
            Request = request is null
                ? null
                : new HolderRequest(request.Text("htm"), request.Text("htu"), request.OptionalText("nonce")),
        };
        if (access.Text("purpose") == "local")
        {
            using var key = LocalKey.FromBytes(access.Bytes("key"));
            return Token.Open(key, access.Text("token"), rules);
        }
        using var verifying = PublicKey.FromBytes(access.Bytes("issuer-public-key"));
        return Token.Verify(verifying, access.Text("token"), rules);
    }

    private static void CheckRaw(JsonNode test, Func<string, byte[], byte[], byte[]> open)
    {
        var footer = Encoding.UTF8.GetBytes(test.Text("footer"));
        var bound = Encoding.UTF8.GetBytes(test.Text("implicit-assertion"));
        if (test.Flag("expect-fail"))
        {
            Assert.Throws<Cb2Exception>(() => open(test.Text("token"), footer, bound));
            return;
        }
        Assert.Equal(test.Text("payload"), Encoding.UTF8.GetString(open(test.Text("token"), footer, bound)));
    }
}
