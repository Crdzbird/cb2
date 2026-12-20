using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Xunit;

namespace Cb2.OAuth.Tests;

public sealed class BridgeTests
{
    private const string Me = "https://me.example";
    private const string Partner = "https://partner.example";
    private const string Type = "urn:ietf:params:oauth:token-type:";

    private readonly SigningCredentials _login = Pair("login-1");
    private readonly SigningCredentials _mine = Pair("me-1");

    private static SigningCredentials Pair(string id) =>
        new(new ECDsaSecurityKey(ECDsa.Create(ECCurve.NamedCurves.nistP256)) { KeyId = id }, "ES256");

    private string Jwt() => new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
    {
        Issuer = "https://login.example",
        Audience = "my-api",
        Claims = new Dictionary<string, object> { ["sub"] = "ana", ["client_id"] = "web", ["scope"] = "read write" },
        Expires = DateTime.UtcNow.AddMinutes(10),
        SigningCredentials = _login,
        TokenType = "at+jwt",
    });

    private BridgeBuilder Builder()
    {
        var key = JsonWebKeyConverter.ConvertFromSecurityKey(_login.Key);
        var keys = new JsonObject
        {
            ["keys"] = new JsonArray(new JsonObject
            {
                ["kty"] = "EC", ["crv"] = "P-256", ["kid"] = "login-1", ["alg"] = "ES256", ["x"] = key.X, ["y"] = key.Y,
            }),
        };
        return new BridgeBuilder(Me).Key(LocalKey.Generate().ToPaserk()).Services("orders", "billing").Partners(_mine, Partner)
            .Trust(new JwtIssuer
            {
                Name = "login", Issuer = "https://login.example", Audience = "my-api", Algorithms = ["ES256"],
                KeySet = keys.ToJsonString(),
            });
    }

    private static async Task<JsonWebToken> ReadAsync(Bridge own, string jwt)
    {
        var keys = new JsonWebKeySet(own.Jwks());
        Assert.False(keys.Keys[0].HasPrivateKey);
        var found = await new JsonWebTokenHandler().ValidateTokenAsync(jwt, new TokenValidationParameters
        {
            ValidIssuer = Me, ValidAudience = Partner, IssuerSigningKeys = keys.Keys,
        });
        Assert.True(found.IsValid, found.Exception?.Message);
        return (JsonWebToken)found.SecurityToken;
    }

    private static async Task RefusedAsync(string reason, int status, Func<Task> call)
    {
        var refusal = await Assert.ThrowsAsync<OAuthException>(call);
        Assert.Equal((reason, status), (refusal.Reason, refusal.Status));
    }

    private static double Left(Claims claims) => (claims.ExpiresAt!.Value - DateTimeOffset.UtcNow).TotalSeconds;

    [Fact]
    public async Task ThereAndBack()
    {
        var own = Builder().Build();
        var token = await own.FromJwtAsync($"Bearer {Jwt()}", "orders", new() { Scope = "read" });
        var claims = await own.OpenAsync($"bearer {token}", "orders", new() { Scope = "read" });
        Assert.Equal(("login|ana", "read", "web"), (claims.Subject, (string?)claims["scope"], (string?)claims["client_id"]));
        var jwt = await ReadAsync(own, await own.ToJwtAsync(token, Partner));
        Assert.Equal(("login|ana", "read"), (jwt.Subject, jwt.GetClaim("scope").Value));
    }

    [Fact]
    public async Task AFunctionChangesATokenInEitherDirection()
    {
        var seen = new List<string>();
        var own = Builder().Change(async (draft, old) =>
        {
            await Task.Yield();
            seen.Add($"{draft.IsJwt} {old["sub"]}");
            draft.Claims["tenant"] = "acme";
        }).Build();
        var token = await own.FromJwtAsync(Jwt(), "orders", new CallOptions().Change((draft, _) =>
        {
            draft.Subject = "user-1";
            draft.Scope = ["read", "print"];
            draft.Lifetime = TimeSpan.FromMinutes(1);
            draft.Claims["role"] = "admin";
        }));
        var claims = await own.OpenAsync(token, "orders", new() { Scope = "read print" });
        Assert.Equal(("user-1", "acme", "admin"), (claims.Subject, (string?)claims["tenant"], (string?)claims["role"]));
        Assert.True(Left(claims) <= 60);
        var made = await own.ToJwtAsync(token, Partner, new CallOptions().Change((draft, old) =>
            draft.Claims["role"] = old["role"]!.DeepClone()));
        var jwt = await ReadAsync(own, made);
        Assert.Equal(("acme", "admin"), (jwt.GetClaim("tenant").Value, jwt.GetClaim("role").Value));
        Assert.Equal(["False ana", "True user-1"], seen);
    }

    [Fact]
    public async Task ACb2TokenBecomesAnotherAndNeverLivesLonger()
    {
        var own = Builder().Build();
        var token = await own.IssueAsync(new Grant("ben", "web", "orders")
        {
            Scope = "read write", Lifetime = TimeSpan.FromSeconds(100), Claims = new() { ["role"] = "ops" },
        });
        var other = await own.ChangeAsync(token, "billing", new CallOptions { Scope = "read" }.Change((draft, _) =>
        {
            draft.Lifetime = TimeSpan.FromDays(1);
            draft.Claims["reason"] = "refund";
        }));
        var claims = await own.OpenAsync(other, "billing");
        Assert.Equal(("ben", "read", "ops", "refund"),
            (claims.Subject, (string?)claims["scope"], (string?)claims["role"], (string?)claims["reason"]));
        Assert.True(Left(claims) <= 100);
        var tied = await own.IssueAsync(new Grant("ben", "web", "orders") { Confirmation = LocalKey.Generate().ToPaserk() });
        await RefusedAsync("missing_proof", 401, () => own.ChangeAsync(tied, "orders"));
    }

    [Theory]
    [InlineData("iss")]
    [InlineData("aud")]
    [InlineData("exp")]
    [InlineData("sub")]
    [InlineData("cnf")]
    public async Task AChangeCannotPutIn(string name)
    {
        var own = Builder().Build();
        var puts = new CallOptions().Change((draft, _) => draft.Claims[name] = "x");
        await Assert.ThrowsAsync<ArgumentException>(() => own.FromJwtAsync(Jwt(), "orders", puts));
        var token = await own.FromJwtAsync(Jwt(), "orders");
        await Assert.ThrowsAsync<ArgumentException>(() => own.ToJwtAsync(token, Partner, puts));
    }

    [Fact]
    public async Task AChangeCannotMakeATokenLiveLonger()
    {
        var own = Builder().Build();
        var token = await own.FromJwtAsync(Jwt(), "orders", new CallOptions().Change((draft, old) =>
        {
            draft.Lifetime = TimeSpan.FromDays(1);
            old["exp"] = 9_999_999_999;
        }));
        Assert.True(Left(await own.OpenAsync(token, "orders")) <= 600);
        await Assert.ThrowsAsync<ArgumentException>(() =>
            own.ToJwtAsync(token, Partner, new CallOptions().Change((draft, _) => draft.Subject = "")));
    }

    [Fact]
    public async Task RefusalsHaveAStatusToAnswerWith()
    {
        var own = Builder().Build();
        var token = await own.IssueAsync(new Grant("ben", "web", "orders") { Scope = "read" });
        await RefusedAsync("audience_mismatch", 401, () => own.OpenAsync(token, "billing"));
        await RefusedAsync("scope", 403, () => own.OpenAsync(token, "orders", new() { Scope = "write" }));
        await RefusedAsync("invalid", 401, () => own.OpenAsync(null, "orders"));
        await RefusedAsync("audience", 400, () => own.ToJwtAsync(token, "https://stranger.example"));
        await RefusedAsync("audience", 400, () => own.IssueAsync(new Grant("ben", "web", "payroll")));
    }

    [Fact]
    public async Task TheTokenEndpointGoesBothWays()
    {
        var own = Builder().Change((draft, _) => draft.Claims["via"] = "endpoint").Build();
        var form = new Dictionary<string, string>
        {
            ["grant_type"] = "urn:ietf:params:oauth:grant-type:token-exchange",
            ["subject_token_type"] = Type + "access_token",
            ["subject_token"] = Jwt(),
            ["audience"] = "orders",
        };
        var made = (string)(await own.AnswerAsync(form)).Body["access_token"]!;
        Assert.Equal("endpoint", (string?)(await own.OpenAsync(made, "orders"))["via"]);
        (form["subject_token"], form["audience"], form["requested_token_type"]) = (made, Partner, Type + "jwt");
        Assert.Equal(200, (await own.AnswerAsync(form)).Status);
        Assert.Equal("login|ana", (string?)(await own.IntrospectAsync(made, "orders"))["sub"]);
        Assert.False((bool)(await own.IntrospectAsync(made, "billing"))["active"]!);
    }

    [Fact]
    public async Task KeysChangeAndPairsPublishTheirHalves()
    {
        var (old, recent) = (SecretKey.Generate().ToPaserk(), SecretKey.Generate().ToPaserk());
        var token = await Builder().Key(old).Build().IssueAsync(new Grant("ben", "web", "orders"));
        var own = Builder().Key(recent, old).Build();
        Assert.Equal("ben", (await own.OpenAsync(token, "orders")).Subject);
        Assert.Equal(2, JsonNode.Parse(own.PublicKeys())!["keys"]!.AsArray().Count);
        BridgeBuilder[] wrong =
        [
            Builder().Key(), Builder().Key("secret"), Builder().Key(LocalKey.Generate().ToPaserk(), old),
            Builder().Services(), Builder().Partners(_mine),
        ];
        foreach (var one in wrong) Assert.Throws<ArgumentException>(() => one.Build());
    }

    [Fact]
    public void TheProvidersHaveTheSettingsOfTheDocument()
    {
        const string Tenant = "3b2c1d4e-0000-4000-8000-000000000000";
        JwtIssuer[] all =
        [
            Providers.Google("client", "read"), Providers.Auth0("https://me.eu.auth0.com/", "api"),
            Providers.Entra(Tenant, "api"), Providers.Keycloak("https://login.example/realms/main/", "api"),
        ];
        Assert.Equal(
            [
                "https://accounts.google.com", "https://me.eu.auth0.com/",
                $"https://login.microsoftonline.com/{Tenant}/v2.0", "https://login.example/realms/main",
            ],
            all.Select(one => one.Issuer));
        _ = new JwtVerifier(all);
        var second = Providers.Keycloak("https://b.example/realms/x", "api");
        Assert.Throws<ArgumentException>(() => new JwtVerifier([all[3], second]));
        _ = new JwtVerifier([all[3], second with { Name = "staff" }]);
    }
}
