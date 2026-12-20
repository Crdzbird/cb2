using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Xunit;

namespace Cb2.OAuth.Tests;

public sealed class WaysTests : IDisposable
{
    private const string Login = "https://login.example";
    private const string Me = "https://me.example";
    private const string Partner = "https://partner.example";
    private const string Type = "urn:ietf:params:oauth:token-type:";

    private readonly RSA _rsa = RSA.Create(2048);
    private readonly HttpListener _listener = new();
    private readonly string _base;
    private readonly SigningCredentials _signing;
    private readonly string _keySet;
    private volatile string _cb2Keys = "{}";
    private volatile int _status = 200;
    private int _hits;

    public WaysTests()
    {
        _signing = new(new RsaSecurityKey(_rsa) { KeyId = "1" }, "RS256");
        var open = _rsa.ExportParameters(false);
        _keySet = new JsonObject
        {
            ["keys"] = new JsonArray(new JsonObject
            {
                ["kty"] = "RSA", ["kid"] = "1", ["alg"] = "RS256",
                ["n"] = Base64UrlEncoder.Encode(open.Modulus), ["e"] = Base64UrlEncoder.Encode(open.Exponent),
            }),
        }.ToJsonString();
        _base = $"http://127.0.0.1:{FreePort()}/";
        _listener.Prefixes.Add(_base);
        _listener.Start();
        _ = ServeAsync();
    }

    public void Dispose()
    {
        _listener.Close();
        _rsa.Dispose();
    }

    private static int FreePort()
    {
        using var socket = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
        socket.Start();
        return ((IPEndPoint)socket.LocalEndpoint).Port;
    }

    private async Task ServeAsync()
    {
        while (_listener.IsListening)
        {
            try
            {
                var call = await _listener.GetContextAsync();
                Interlocked.Increment(ref _hits);
                call.Response.StatusCode = _status;
                if (_status == 302) call.Response.RedirectLocation = _base + "jwks";
                call.Response.Close(Encoding.UTF8.GetBytes(call.Request.Url!.AbsolutePath == "/jwks" ? _keySet : _cb2Keys), true);
            }
            catch (Exception end) when (end is HttpListenerException or ObjectDisposedException)
            {
                return;
            }
        }
    }

    private string Jwt(string keyId = "1", params (string Name, JsonNode Value)[] change)
    {
        var claims = new JsonObject
        {
            ["iss"] = Login, ["aud"] = "me", ["sub"] = "user-1", ["client_id"] = "web", ["scope"] = "read write",
            ["exp"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds() + 600,
        };
        foreach (var (name, value) in change) claims[name] = value;
        var signing = new SigningCredentials(new RsaSecurityKey(_rsa) { KeyId = keyId }, "RS256");
        return new JsonWebTokenHandler().CreateToken(
            claims.ToJsonString(), signing, new Dictionary<string, object> { ["typ"] = "at+jwt" });
    }

    private JwtIssuer Issuer() => new() { Issuer = Login, Audience = "me", Algorithms = ["RS256"], KeySet = _keySet };

    private JwtVerifier Remote() => new([Issuer() with { KeySet = null, KeysAt = new Uri(_base + "jwks") }]);

    private static AccessTokens Own() => new(Me, AccessKeys.Shared(LocalKey.Generate()));

    private static async Task RefusedAsync(string code, string reason, Func<Task> call) =>
        Assert.Equal($"{code}: {reason}", (await Assert.ThrowsAsync<OAuthException>(call)).Message);

    [Fact]
    public async Task MadeUpKeyNamesDoNotFetchTheListAgain()
    {
        var jwts = Remote();
        Assert.Equal("user-1", (await jwts.VerifyAsync(Jwt())).Subject);
        for (var i = 0; i < 5; i++) await RefusedAsync("invalid_token", "signature", () => jwts.VerifyAsync(Jwt($"made-up-{i}")));
        Assert.Equal(1, _hits);
    }

    [Theory]
    [InlineData(500)]
    [InlineData(302)]
    public async Task AProviderThatIsDownIsNoFaultOfTheToken(int status)
    {
        _status = status;
        await RefusedAsync("temporarily_unavailable", "keys", () => Remote().VerifyAsync(Jwt()));
    }

    [Fact]
    public void WhatIsUnsafeIsRefusedAtTheStart()
    {
        JwtIssuer[] unsafeOnes =
        [
            Issuer() with { Algorithms = ["HS256"] },
            Issuer() with { Algorithms = ["none"] },
            Issuer() with { Algorithms = [] },
            Issuer() with { Audience = "" },
            Issuer() with { KeySet = null },
            Issuer() with { KeySet = null, KeysAt = new Uri("http://login.example/jwks") },
            Issuer() with { KeySet = null, KeysAt = new Uri("file:///etc/passwd") },
            Issuer() with { Scopes = _ => ["admin"] },
        ];
        foreach (var issuer in unsafeOnes) Assert.Throws<ArgumentException>(() => new JwtVerifier([issuer]));
        Assert.Throws<ArgumentException>(() => new JwtVerifier([Issuer(), Issuer() with { Issuer = "https://other.example" }]));
        var secret = new SigningCredentials(new SymmetricSecurityKey(new byte[32]) { KeyId = "1" }, "HS256");
        Assert.Throws<ArgumentException>(() => new HandOut(Own(), ["orders"], Me, secret, Service.Named(Partner)));
    }

    [Fact]
    public async Task ATokenTiedToAClientNeedsTheWordOfTheCaller()
    {
        var exchange = new Exchange(new JwtVerifier([Issuer()]), Own(), Service.Named("orders"));
        var tied = Jwt("1", ("cnf", new JsonObject { ["jkt"] = "x" }));
        await RefusedAsync("invalid_token", "sender_constrained", () => exchange.ExchangeAsync(tied, "orders"));
        Assert.NotEmpty((await exchange.ExchangeAsync(tied, "orders", checks: new() { ProofChecked = true })).Token);
    }

    [Fact]
    public async Task ServicesFollowAChangeOfKeys()
    {
        using var first = SecretKey.Generate();
        using var second = SecretKey.Generate();
        var time = new FixedTime(DateTimeOffset.UtcNow);
        _cb2Keys = AccessKeys.Publish(first);
        var service = new AccessTokens(Me, AccessKeys.At(new Uri(_base + "keys"), time), time);
        var grant = new Grant("u", "web", "orders");
        var old = new AccessTokens(Me, AccessKeys.Signing(first)).Issue(grant).Token;
        var fresh = new AccessTokens(Me, AccessKeys.Signing(second, first)).Issue(grant).Token;
        Assert.Equal("u", (await service.VerifyAsync(old, "orders")).Subject);
        await RefusedAsync("invalid_token", "invalid", () => service.VerifyAsync(fresh, "orders"));
        Assert.Equal(1, _hits);
        _cb2Keys = AccessKeys.Publish(second, first);
        time.Now += TimeSpan.FromSeconds(31);
        Assert.Equal("u", (await service.VerifyAsync(fresh, "orders")).Subject);
        Assert.Equal("u", (await service.VerifyAsync(old, "orders")).Subject);
        Assert.Throws<InvalidOperationException>(() => service.Issue(grant));
    }

    [Fact]
    public async Task HandsOut()
    {
        var tokens = Own();
        var way = new HandOut(tokens, ["orders"], Me, _signing, new Dictionary<string, Service> { [Partner] = new() { Scopes = ["read"] } });
        var grant = new Grant("u", "web", "orders") { Scope = "read write", Lifetime = TimeSpan.FromSeconds(100) };
        var made = await way.ExchangeAsync(tokens.Issue(grant).Token, Partner);
        var result = await new JsonWebTokenHandler().ValidateTokenAsync(made.Token, new TokenValidationParameters
        {
            IssuerSigningKey = _signing.Key, ValidIssuer = Me, ValidAudience = Partner, ValidTypes = ["at+jwt"],
        });
        Assert.True(result.IsValid, result.Exception?.Message);
        Assert.Equal(("u", "web", "read"), (result.Claims["sub"], result.Claims["client_id"], result.Claims["scope"]));
        Assert.True(made.ExpiresIn <= TimeSpan.FromSeconds(100));
        var elsewhere = tokens.Issue(grant with { Audience = "billing" }).Token;
        await RefusedAsync("invalid_token", "audience_mismatch", () => way.ExchangeAsync(elsewhere, Partner));
    }

    [Fact]
    public async Task AnswersAtATokenEndpoint()
    {
        var tokens = Own();
        var exchange = new Exchange(new JwtVerifier([Issuer()]), tokens, Service.Named("orders"));
        var handOut = new HandOut(tokens, ["orders"], Me, _signing, Service.Named(Partner));
        var endpoint = new TokenEndpoint(exchange, handOut);
        var form = new Dictionary<string, string>
        {
            ["grant_type"] = "urn:ietf:params:oauth:grant-type:token-exchange",
            ["subject_token"] = Jwt(),
            ["subject_token_type"] = Type + "jwt",
            ["audience"] = "orders",
            ["scope"] = "read",
        };
        Dictionary<string, string> With(params (string Name, string Value)[] change)
        {
            var all = new Dictionary<string, string>(form);
            foreach (var (name, value) in change) all[name] = value;
            return all;
        }

        var answer = await endpoint.AnswerAsync(form);
        Assert.Equal((200, "read"), (answer.Status, (string?)answer.Body["scope"]));
        var back = With(("subject_token", (string)answer.Body["access_token"]!), ("subject_token_type", Type + "access_token"),
            ("requested_token_type", Type + "jwt"), ("audience", Partner));
        Assert.StartsWith("eyJ", (string?)(await endpoint.AnswerAsync(back)).Body["access_token"], StringComparison.Ordinal);
        (string, string, string)[] wrong =
        [
            ("subject_token", "nonsense", "invalid_grant"),
            ("subject_token_type", Type + "id_token", "invalid_grant"),
            ("audience", "billing", "invalid_target"),
            ("scope", "admin", "invalid_scope"),
            ("grant_type", "password", "invalid_request"),
            ("actor_token", "x", "invalid_request"),
            ("resource", "orders", "invalid_request"),
            ("requested_token_type", Type + "refresh_token", "invalid_request"),
        ];
        foreach (var (name, value, error) in wrong)
            Assert.Equal(error, (string?)(await endpoint.AnswerAsync(With((name, value)))).Body["error"]);
        Assert.Equal(400, (await endpoint.AnswerAsync(form.Append(new("scope", "admin")))).Status);
        Assert.Equal(400, (await new TokenEndpoint(null, handOut).AnswerAsync(form)).Status);
    }

    [Fact]
    public async Task ClaimsAndRulesOfYourOwnCannotReplaceThoseOfTheToken()
    {
        var tokens = Own();
        var grant = new Grant("u", "web", "billing") { Scope = "read" };
        Assert.Throws<ArgumentException>(() => tokens.Issue(grant with { Claims = new JsonObject { ["sub"] = "admin" } }));
        var token = tokens.Issue(grant).Token;
        var loose = new Rules { AllowAnyAudience = true, AllowAnyIssuer = true };
        await RefusedAsync("invalid_token", "audience_mismatch", () => tokens.VerifyAsync(token, "orders", rules: loose));
        await RefusedAsync("insufficient_scope", "scope", () => tokens.VerifyAsync(token, "billing", "write"));
    }

    [Fact]
    public async Task RealTokensOfKeycloak()
    {
        if (Environment.GetEnvironmentVariable("TOKENS") is not { Length: > 0 } file) return;
        var issuer = Environment.GetEnvironmentVariable("ISSUER")!;
        var from = Json.Parse(await File.ReadAllTextAsync(file));
        var tokens = Own();
        Exchange For(string type) => new(new JwtVerifier([new()
        {
            Issuer = issuer, Audience = "my-api", Algorithms = ["RS256"], Type = type,
            KeysAt = new Uri(issuer + "/protocol/openid-connect/certs"),
        }]), tokens, Service.Named("orders"), "preferred_username");
        string Of(string client, string kind) => (string)from[client]![kind]!;

        foreach (var (type, client) in new[] { ("JWT", "web"), ("at+jwt", "rfc9068") })
        {
            var made = await For(type).ExchangeAsync(Of(client, "access_token"), "orders");
            Assert.Equal("ana", (string?)(await tokens.VerifyAsync(made.Token, "orders"))["preferred_username"]);
            await Assert.ThrowsAsync<OAuthException>(() => For(type).ExchangeAsync(Of(client, "id_token"), "orders"));
        }
        await RefusedAsync("invalid_token", "audience", () => For("JWT").ExchangeAsync(Of("no_audience", "access_token"), "orders"));
    }
}
