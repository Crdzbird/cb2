namespace Cb2.OAuth;

/// <summary>
/// Login providers with what docs/OAUTH.md says about each filled in. Use <c>with</c> for anything that is different
/// for you.
/// </summary>
public static class Providers
{
    /// <summary>Google: its ID tokens, for your client, to sign users in.</summary>
    /// <param name="clientId">The id of your client.</param>
    /// <param name="scopes">What a user who signed in gets.</param>
    /// <returns>The provider.</returns>
    public static JwtIssuer Google(string clientId, params string[] scopes) => new()
    {
        Name = "google",
        Issuer = "https://accounts.google.com",
        Audience = clientId,
        Algorithms = ["RS256"],
        KeysAt = new Uri("https://www.googleapis.com/oauth2/v3/certs"),
        Accepts = JwtKind.IdToken,
        Scopes = _ => scopes,
    };

    /// <summary>Auth0.</summary>
    /// <param name="domain">The domain of your tenant.</param>
    /// <param name="audience">The identifier of your API there.</param>
    /// <returns>The provider.</returns>
    public static JwtIssuer Auth0(string domain, string audience)
    {
        ArgumentNullException.ThrowIfNull(domain);
        var issuer = $"https://{domain.Replace("https://", "", StringComparison.Ordinal).TrimEnd('/')}/";
        return Access("auth0", issuer, audience, issuer + ".well-known/jwks.json");
    }

    /// <summary>Microsoft Entra.</summary>
    /// <param name="tenantId">One tenant you let in.</param>
    /// <param name="audience">The client id of your API there.</param>
    /// <returns>The provider.</returns>
    public static JwtIssuer Entra(string tenantId, string audience)
    {
        var tenant = $"https://login.microsoftonline.com/{tenantId}";
        return Access("entra", tenant + "/v2.0", audience, tenant + "/discovery/v2.0/keys");
    }

    /// <summary>Keycloak.</summary>
    /// <param name="realm">The address of the realm.</param>
    /// <param name="audience">What its audience mapper adds for your service.</param>
    /// <returns>The provider.</returns>
    public static JwtIssuer Keycloak(string realm, string audience)
    {
        ArgumentNullException.ThrowIfNull(realm);
        var issuer = realm.TrimEnd('/');
        return Access("keycloak", issuer, audience, issuer + "/protocol/openid-connect/certs");
    }

    private static JwtIssuer Access(string name, string issuer, string audience, string keys) => new()
    {
        Name = name, Issuer = issuer, Audience = audience, Algorithms = ["RS256"], KeysAt = new Uri(keys), Type = "JWT",
    };
}
