using System.Text.Json.Nodes;
using Cb2;
using Cb2.OAuth;

var provider = new LoginProvider();

Console.WriteLine("Way 1: the JWT of a login provider becomes a cb2 token of yours");
using var key = LocalKey.Generate();
var tokens = new AccessTokens("https://me.example", AccessKeys.Shared(key));
var login = new JwtIssuer
{
    Issuer = "https://login.example", Audience = "my-api", Algorithms = ["ES256"], KeySet = provider.Keys,
};
var exchange = new Exchange(new JwtVerifier([login]), tokens, Service.Named("orders", "billing"));

var jwt = provider.SignIn("ana");
var ana = await exchange.ExchangeAsync(jwt, "orders", scope: "read");
var opened = await tokens.VerifyAsync(ana.Token, "orders", scope: "read");
Console.WriteLine($"  in:  {Say("JWT", LoginProvider.Read(jwt))}");
Console.WriteLine($"  out: {Say("cb2", opened.Fields)}");
Console.WriteLine($"  orders opens it:  welcome {opened["sub"]}");
Console.WriteLine($"  billing opens it: {await Refusal(() => tokens.VerifyAsync(ana.Token, "billing"))}");
var forged = new LoginProvider().SignIn("ana");
Console.WriteLine($"  a forged JWT:     {await Refusal(() => exchange.ExchangeAsync(forged, "orders"))}");

Console.WriteLine("\nWay 2: your own login server issues cb2");
var ben = tokens.Issue(new Grant("ben", "web", "orders") { Scope = "read" });
Console.WriteLine($"  out: {Say("cb2", (await tokens.VerifyAsync(ben.Token, "orders")).Fields)}");
var toOrders = await Introspection.AnswerAsync(tokens, ben.Token, "orders");
var toBilling = await Introspection.AnswerAsync(tokens, ben.Token, "billing");
Console.WriteLine($"  orders asks about it:  {Active(toOrders)}");
Console.WriteLine($"  billing asks about it: {Active(toBilling)}");

Console.WriteLine("\nWay 3: a cb2 token becomes a JWT for an outside service");
var handOut = new HandOut(
    tokens, ["orders"], "https://me.example", LoginProvider.NewKey("me-1"), Service.Named("https://partner.example"));
var made = await handOut.ExchangeAsync(ana.Token, "https://partner.example");
Console.WriteLine($"  in:  {Say("cb2", opened.Fields)}");
Console.WriteLine($"  out: {Say("JWT", LoginProvider.Read(made.Token))}");

Console.WriteLine("\nWay 1 as a request to a token endpoint");
var endpoint = new TokenEndpoint(exchange);
var good = await endpoint.AnswerAsync(Form("orders"));
var bad = await endpoint.AnswerAsync(Form("payroll"));
Console.WriteLine($"  for orders:  {good.Status}, {good.Body["token_type"]} {((string)good.Body["access_token"]!)[..9]}");
Console.WriteLine($"  for payroll: {bad.Status}, {bad.Body["error"]}");

static string Say(string kind, JsonObject claims) =>
    $"{kind} from {claims["iss"]}: {claims["sub"]}, for {claims["aud"]}, may {claims["scope"]}";

static string Active(JsonObject answer) =>
    (bool)answer["active"]! ? $"active, {answer["sub"]} may {answer["scope"]}" : "not active";

static async Task<string> Refusal(Func<Task> call)
{
    try
    {
        await call();
        return "accepted";
    }
    catch (OAuthException refused)
    {
        return $"refused, {refused.Reason}";
    }
}

Dictionary<string, string> Form(string audience) => new()
{
    ["grant_type"] = "urn:ietf:params:oauth:grant-type:token-exchange",
    ["subject_token"] = jwt,
    ["subject_token_type"] = "urn:ietf:params:oauth:token-type:access_token",
    ["audience"] = audience,
};
