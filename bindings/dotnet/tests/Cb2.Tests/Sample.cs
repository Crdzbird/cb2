namespace Cb2.Tests;

internal static class Sample
{
    public const string Issuer = "https://issuer.example";
    public const string Target = "https://api.example/v1/me";

    public static readonly DateTimeOffset Now = DateTimeOffset.FromUnixTimeSeconds(1_700_000_000);

    public static Rules Rules { get; } = new() { Issuer = Issuer, Audience = "api", Now = Now };

    public static Claims Claims(string? confirmation = null) => new()
    {
        Issuer = Issuer,
        Subject = "user-1",
        Audience = "api",
        ExpiresAt = Now.AddMinutes(15),
        IssuedAt = Now,
        Id = "id-1",
        Confirmation = confirmation,
        ["role"] = "admin",
    };

    public static Cb2Exception Refused(ErrorCode code, Action action)
    {
        var refusal = Assert.Throws<Cb2Exception>(action);
        Assert.Equal(code, refusal.Code);
        return refusal;
    }
}
