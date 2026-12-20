using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

/// <summary>
/// Stands in for Google, Auth0, Entra or Keycloak, so that the example runs without an account. A real provider
/// signs the user in, makes the JWT and publishes its keys; your server does none of this.
/// </summary>
internal sealed class LoginProvider
{
    private readonly SigningCredentials _signing = NewKey("login-1");

    public string Keys
    {
        get
        {
            var key = JsonWebKeyConverter.ConvertFromECDsaSecurityKey((ECDsaSecurityKey)_signing.Key);
            var open = new JsonObject
            {
                ["kty"] = "EC", ["crv"] = "P-256", ["kid"] = "login-1", ["alg"] = "ES256", ["x"] = key.X, ["y"] = key.Y,
            };
            return new JsonObject { ["keys"] = new JsonArray(open) }.ToJsonString();
        }
    }

    public static SigningCredentials NewKey(string id) =>
        new(new ECDsaSecurityKey(ECDsa.Create(ECCurve.NamedCurves.nistP256)) { KeyId = id }, "ES256");

    public string SignIn(string user) => new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
    {
        Issuer = "https://login.example",
        Audience = "my-api",
        Claims = new Dictionary<string, object> { ["sub"] = user, ["client_id"] = "web", ["scope"] = "read write" },
        Expires = DateTime.UtcNow.AddMinutes(10),
        SigningCredentials = _signing,
        TokenType = "at+jwt",
    });

    /// <summary>The claims, unchecked, only to show them.</summary>
    public static JsonObject Read(string jwt) =>
        JsonNode.Parse(Base64UrlEncoder.Decode(jwt.Split('.')[1]))!.AsObject();
}
