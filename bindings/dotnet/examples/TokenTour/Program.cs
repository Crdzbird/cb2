using Cb2;

Console.WriteLine($"cb2 {Cb2Library.Version}");

var claims = new Claims
{
    Issuer = "https://issuer.example",
    Subject = "user-1",
    Audience = "api",
    ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(15),
    Id = Guid.NewGuid().ToString(),
    ["role"] = "admin",
};
var rules = new Rules { Issuer = "https://issuer.example", Audience = "api" };

using var shared = LocalKey.Generate();
var sealedToken = Token.Seal(shared, claims);
var opened = Token.Open(shared, sealedToken, rules);
Console.WriteLine($"shared key: {sealedToken.Length} bytes, role {opened["role"]}");

using var signing = SecretKey.Generate();
using var verifying = signing.ToPublicKey();
var signedToken = Token.Sign(signing, claims);
var verified = Token.Verify(verifying, signedToken, rules);
Console.WriteLine($"signed: {signedToken.Length} bytes, subject {verified.Subject}");

using var table = new ClaimTable("https://issuer.example", "api");
var compactToken = Compact.Seal(shared, claims, table: table);
Compact.Open(shared, compactToken, rules, table: table);
Console.WriteLine($"compact: {compactToken.Length} bytes");

using var proofKey = LocalKey.Generate();
claims.Confirmation = proofKey.ToPaserk();
var boundToken = Token.Seal(shared, claims);
var request = new HolderRequest("GET", "https://api.example/v1/me");
var proof = Holder.Prove(proofKey, request, boundToken);
var seen = new HashSet<string>();
var bound = rules with { Proof = proof, Request = request, ProofReplay = seen.Add };
Token.Open(shared, boundToken, bound);
Console.WriteLine("holder proof: accepted");

try
{
    Token.Open(shared, boundToken, bound);
}
catch (Cb2Exception refusal)
{
    Console.WriteLine($"the same proof again: {refusal.CodeName}");
}

using var recipient = RecipientKey.Generate();
using var recipientPublic = recipient.ToPublicKey();
using var received = KeySeal.Unseal(KeySeal.Seal(shared, recipientPublic), recipient);
Token.Open(received, sealedToken, rules);
Console.WriteLine("sealed key: opens the same token");
