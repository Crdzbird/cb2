using Paseto;
using Paseto.Builder;
using Paseto.Cryptography.Key;

namespace Cb2.Benchmarks;

/// <summary>What both PASETO v4 purposes have in common.</summary>
internal abstract class PasetoCase(Purpose purpose) : ITokenCase
{
    private static readonly PasetoTokenValidationParameters Rules = new()
    {
        ValidateLifetime = true,
        ValidateIssuer = true,
        ValidIssuer = Sample.Issuer,
        ValidateAudience = true,
        ValidAudience = Sample.Audience,
    };

    protected abstract PasetoKey Issuing { get; }

    protected abstract PasetoKey Verifying { get; }

    public string Issue() => new PasetoBuilder().UseV4(purpose)
        .WithKey(Issuing)
        .Issuer(Sample.Issuer)
        .Subject(Sample.Subject)
        .Audience(Sample.Audience)
        .TokenIdentifier(Sample.Id)
        .IssuedAt(Sample.IssuedAt.UtcDateTime)
        .Expiration(Sample.ExpiresAt.UtcDateTime)
        .AddClaim("role", Sample.Role)
        .Encode();

    public void Verify(string token)
    {
        var result = new PasetoBuilder().UseV4(purpose).WithKey(Verifying).Decode(token, Rules);
        if (!result.IsValid)
            throw result.Exception;
        Sample.Check(result.Paseto.Payload["sub"], result.Paseto.Payload["role"]);
    }

    public override string ToString() => purpose == Purpose.Local ? "PASETO v4.local" : "PASETO v4.public";
}
