using System.Text.Json.Nodes;
using Xunit;

namespace Cb2.OAuth.Tests;

/// <summary>The cases every implementation of docs/OAUTH.md answers the same way, but for those that need EdDSA.</summary>
public sealed class CasesTests
{
    private static readonly JsonObject Cases = Json.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "cases.json")));
    private static readonly long Now = (long)Cases["now"]!;
    private static readonly FixedTime Time = new(DateTimeOffset.FromUnixTimeSeconds(Now));
    private static readonly JwtVerifier Jwts = new(
        Entries(Cases, "issuers").Where(entry => !entry.ContainsKey("needs")).Select(Issuer).ToArray(), Time);

    private static readonly JsonObject Own = (JsonObject)Cases["access_tokens"]!;
    private static readonly AccessTokens Local =
        new("https://me.example", AccessKeys.Shared(LocalKey.FromPaserk((string)Own["local_key"]!)), Time);

    private static readonly AccessTokens Signed =
        new("https://me.example", AccessKeys.Checking(PublicKey.FromPaserk((string)Own["public_key"]!)), Time);

    public static TheoryData<string> JwtNames => Names(Cases, "jwts");

    public static TheoryData<string> ExchangeNames => Names(Cases, "exchange");

    public static TheoryData<string> TokenNames => Names(Own, "tokens");

    [Theory]
    [MemberData(nameof(JwtNames))]
    public async Task Jwt(string name)
    {
        var entry = Entry(Cases, "jwts", name);
        var checks = new JwtChecks
        {
            Nonce = (string?)entry["checks"]?["nonce"],
            Kind = (string?)entry["checks"]?["kind"] switch
            {
                "id_token" => JwtKind.IdToken,
                "access_token" => JwtKind.AccessToken,
                _ => null,
            },
        };
        var verify = () => Jwts.VerifyAsync((string)entry["token"]!, checks);
        if (entry["refused"] is { } reason)
        {
            var refusal = await Assert.ThrowsAsync<OAuthException>(verify);
            Assert.Equal(("invalid_token", (string)reason!), (refusal.Code, refusal.Reason));
            return;
        }
        var found = await verify();
        var accepted = entry["accepted"]!;
        Assert.Equal(((string)accepted["subject"]!, (string)accepted["client_id"]!), (found.Subject, found.ClientId));
        Assert.Equal(Texts(accepted["scope"]), found.Scope);
    }

    [Theory]
    [MemberData(nameof(ExchangeNames))]
    public async Task Exchanges(string name)
    {
        var services = ((JsonObject)Cases["services"]!).ToDictionary(service => service.Key, service => new Service
        {
            Scopes = service.Value!["scopes"] is { } scopes ? Texts(scopes) : null,
            Lifetime = service.Value["lifetime"] is { } seconds ? TimeSpan.FromSeconds((int)seconds) : null,
        });
        var exchange = new Exchange(Jwts, Local, services, "email");
        var entry = Entry(Cases, "exchange", name);
        var token = (string)Entry(Cases, "jwts", (string)entry["jwt"]!)["token"]!;
        var audience = (string)entry["audience"]!;
        var swap = () => exchange.ExchangeAsync(token, audience, (string?)entry["asked"]);
        if (entry["error"] is { } error)
        {
            Assert.Equal((string)error!, (await Assert.ThrowsAsync<OAuthException>(swap)).Code);
            return;
        }
        var made = await swap();
        Assert.Equal(((int)entry["expires_in"]!, (string)entry["scope"]!), ((int)made.ExpiresIn.TotalSeconds, made.Scope));
        var claims = await Local.VerifyAsync(made.Token, audience);
        Assert.Equal("user@example.com", (string?)claims["email"]);
        Assert.Equal(Now + (int)made.ExpiresIn.TotalSeconds, claims.ExpiresAt!.Value.ToUnixTimeSeconds());
        var old = (await Jwts.VerifyAsync(token)).Claims;
        Assert.Equal(((string?)old["iss"], (string?)old["jti"]), ((string?)claims["origin"]!["iss"], (string?)claims["origin"]!["jti"]));
    }

    [Theory]
    [MemberData(nameof(TokenNames))]
    public async Task Tokens(string name)
    {
        var entry = Entry(Own, "tokens", name);
        var token = (string)entry["token"]!;
        var tokens = token.StartsWith("cb2.public.", StringComparison.Ordinal) ? Signed : Local;
        var answer = await Introspection.AnswerAsync(tokens, token, "orders");
        if (entry["refused"] is { } reason)
        {
            var refusal = await Assert.ThrowsAsync<OAuthException>(() => tokens.VerifyAsync(token, "orders"));
            Assert.Equal(("invalid_token", (string)reason!), (refusal.Code, refusal.Reason));
            Assert.Equal("""{"active":false}""", answer.ToJsonString());
            return;
        }
        var claims = await tokens.VerifyAsync(token, "orders", "read");
        foreach (var member in new[] { "sub", "client_id", "scope", "exp" })
            Assert.Equal((string?)entry["claims"]![member], (string?)claims[member]);
        Assert.Equal(Now + 900, (long)answer["exp"]!);
    }

    private static JwtIssuer Issuer(JsonObject given)
    {
        var signsIn = (string?)given["accepts"] == "id_token";
        return new()
        {
            Issuer = (string)given["issuer"]!,
            Audience = (string)given["audience"]!,
            Algorithms = Texts(given["algorithms"]),
            KeySet = given["jwks"]!.ToJsonString(),
            Accepts = signsIn ? JwtKind.IdToken : JwtKind.AccessToken,
            Type = (string?)given["type"],
            Clients = Texts(given["clients"]),
            Scopes = signsIn ? _ => Texts(given["scopes"]) : null,
            Subject = claims => (string?)given["subject_prefix"] + (string?)claims["sub"],
        };
    }

    private static string[] Texts(JsonNode? list) => list?.AsArray().Select(item => (string)item!).ToArray() ?? [];

    private static IEnumerable<JsonObject> Entries(JsonObject from, string name) => from[name]!.AsArray().OfType<JsonObject>();

    private static JsonObject Entry(JsonObject from, string list, string name) =>
        Entries(from, list).Single(entry => (string?)entry["name"] == name);

    private static TheoryData<string> Names(JsonObject from, string list) =>
        new(Entries(from, list).Where(entry => !entry.ContainsKey("needs")).Select(entry => (string)entry["name"]!));
}
