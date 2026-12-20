using System.Text.Json.Nodes;
using Cb2;
using Cb2.OAuth;

const string Partner = "https://partner.example";
var provider = new LoginProvider();
using var key = LocalKey.Generate();

var login = new JwtIssuer
{
    Name = "login", Issuer = "https://login.example", Audience = "my-api", Algorithms = ["ES256"], KeySet = provider.Keys,
};
var bridge = new BridgeBuilder("https://me.example")
    .Key(key.ToPaserk())
    .Trust(login)
    .Services("orders", "billing")
    .Partners(LoginProvider.NewKey("me-1"), Partner)
    .Build();

Console.WriteLine("The JWT of a login provider becomes a cb2 token of yours");
var jwt = provider.SignIn("ana");
var token = await bridge.FromJwtAsync(jwt, "orders", new() { Scope = "read" });
Say("in:  JWT", LoginProvider.Read(jwt));
Say("out: cb2", (await bridge.OpenAsync(token, "orders")).Fields);
Console.WriteLine($"  billing opens it: {await Refusal(() => bridge.OpenAsync(token, "billing"))}");
var forged = new LoginProvider().SignIn("ana");
Console.WriteLine($"  a forged JWT:     {await Refusal(() => bridge.FromJwtAsync(forged, "orders"))}");

Console.WriteLine("\nThe same, changed on the way");
var changed = await bridge.FromJwtAsync(jwt, "orders", new CallOptions().Change((draft, _) =>
{
    draft.Subject = "user-1";
    draft.Scope = ["read", "print"];
    draft.Claims["role"] = "admin";
}));
Say("out: cb2", (await bridge.OpenAsync(changed, "orders")).Fields);

Console.WriteLine("\nA cb2 token becomes a JWT for a partner, changed on the way");
var made = await bridge.ToJwtAsync(changed, Partner, new CallOptions { Scope = "read" }.Change((draft, old) =>
    draft.Claims["role"] = (string?)old["role"] == "admin" ? "buyer" : "guest"));
Say("out: JWT", LoginProvider.Read(made));

Console.WriteLine("\nA cb2 token becomes one for another service");
var other = await bridge.ChangeAsync(changed, "billing", new CallOptions { Scope = "read" }.Change((draft, _) =>
    draft.Claims["role"] = "auditor"));
Say("out: cb2", (await bridge.OpenAsync(other, "billing")).Fields);

Console.WriteLine("\nYour own login makes a cb2 token");
var ben = await bridge.IssueAsync(new Grant("ben", "web", "orders") { Scope = "read" });
Say("out: cb2", (await bridge.OpenAsync($"Bearer {ben}", "orders")).Fields);
Console.WriteLine($"  orders asks about it:  {Active(await bridge.IntrospectAsync(ben, "orders"))}");
Console.WriteLine($"  billing asks about it: {Active(await bridge.IntrospectAsync(ben, "billing"))}");

Console.WriteLine("\nA request to your token endpoint");
var good = await bridge.AnswerAsync(Form("orders"));
var bad = await bridge.AnswerAsync(Form("payroll"));
Console.WriteLine($"  for orders:  {good.Status}, {good.Body["token_type"]} {((string)good.Body["access_token"]!)[..9]}");
Console.WriteLine($"  for payroll: {bad.Status}, {bad.Body["error"]}");

static void Say(string kind, JsonObject claims)
{
    var role = claims["role"] is { } name ? $", role {name}" : "";
    Console.WriteLine($"  {kind} from {claims["iss"]}: {claims["sub"]}, for {claims["aud"]}, may {claims["scope"]}{role}");
}

static string Active(JsonObject answer) => (bool)answer["active"]! ? "active" : "not active";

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
