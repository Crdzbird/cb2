namespace Cb2.Benchmarks;

/// <summary>The claims every library issues, those of the benchmarks of the other bindings.</summary>
internal static class Sample
{
    public const string Issuer = "https://issuer.example";
    public const string Subject = "user-1";
    public const string Audience = "api";
    public const string Id = "4f1c2a9e-6b0d-4e8a-9c3b-2f7d1e5a8b60";
    public const string Role = "admin";

    public static readonly DateTimeOffset IssuedAt = DateTimeOffset.UtcNow;
    public static readonly DateTimeOffset ExpiresAt = IssuedAt.AddHours(1);

    public static Rules Rules { get; } = new() { Issuer = Issuer, Audience = Audience };

    public static Claims Claims() => new()
    {
        Issuer = Issuer,
        Subject = Subject,
        Audience = Audience,
        ExpiresAt = ExpiresAt,
        IssuedAt = IssuedAt,
        Id = Id,
        ["role"] = Role,
    };

    public static void Check(object? subject, object? role)
    {
        if (subject?.ToString() != Subject || role?.ToString() != Role)
            throw new InvalidOperationException("The claims are not the ones that were issued.");
    }

    public static void Check(Claims claims) => Check(claims.Subject, claims["role"]);
}
