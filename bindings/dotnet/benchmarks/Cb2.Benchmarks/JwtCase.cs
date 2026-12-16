using System.Security.Cryptography;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Cb2.Benchmarks;

/// <summary>A JWT of Microsoft.IdentityModel, the library ASP.NET Core uses.</summary>
internal sealed class JwtCase(string algorithm, SecurityKey key) : ITokenCase
{
    private readonly JsonWebTokenHandler _handler = new() { SetDefaultTimesOnTokenCreation = false };
    private readonly SigningCredentials _credentials = new(key, algorithm);
    private readonly TokenValidationParameters _rules = new()
    {
        ValidIssuer = Sample.Issuer,
        ValidAudience = Sample.Audience,
        ValidAlgorithms = [algorithm],
        IssuerSigningKey = key,
        ClockSkew = TimeSpan.Zero,
    };

    public static JwtCase Hs256() =>
        new(SecurityAlgorithms.HmacSha256, new SymmetricSecurityKey(RandomNumberGenerator.GetBytes(32)));

    public static JwtCase Es256() =>
        new(SecurityAlgorithms.EcdsaSha256, new ECDsaSecurityKey(ECDsa.Create(ECCurve.NamedCurves.nistP256)));

    public string Issue() => _handler.CreateToken(new SecurityTokenDescriptor
    {
        Issuer = Sample.Issuer,
        Audience = Sample.Audience,
        IssuedAt = Sample.IssuedAt.UtcDateTime,
        Expires = Sample.ExpiresAt.UtcDateTime,
        Claims = new Dictionary<string, object>
        {
            ["sub"] = Sample.Subject,
            ["jti"] = Sample.Id,
            ["role"] = Sample.Role,
        },
        SigningCredentials = _credentials,
    });

    public void Verify(string token)
    {
        var result = _handler.ValidateTokenAsync(token, _rules).GetAwaiter().GetResult();
        if (!result.IsValid)
            throw result.Exception;
        var read = (JsonWebToken)result.SecurityToken;
        Sample.Check(read.Subject, read.GetClaim("role").Value);
    }

    public override string ToString() => $"JWT {algorithm}";
}
