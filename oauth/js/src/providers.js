/** Login providers with what docs/OAUTH.md says about each filled in. options changes or adds anything JwtIssuer has. */

const address = (text) => `https://${text.replace(/^https:\/\//, "").replace(/\/+$/, "")}`;

/** Google signs users in with ID tokens. clientId is that of your app; scopes is what a user who signed in gets. */
export const google = (clientId, options) => ({
    name: "google",
    issuer: "https://accounts.google.com",
    audience: clientId,
    algorithms: ["RS256"],
    jwksUri: "https://www.googleapis.com/oauth2/v3/certs",
    accepts: "id_token",
    ...options,
});

/** Auth0. domain is that of your tenant, audience the identifier of your API there. */
export const auth0 = (domain, audience, options) => ({
    name: "auth0",
    issuer: `${address(domain)}/`,
    audience,
    algorithms: ["RS256"],
    jwksUri: `${address(domain)}/.well-known/jwks.json`,
    type: "JWT",
    ...options,
});

/** Microsoft Entra. tenantId is one tenant you let in, audience the client id of your API there. */
export const entra = (tenantId, audience, options) => ({
    name: "entra",
    issuer: `https://login.microsoftonline.com/${tenantId}/v2.0`,
    audience,
    algorithms: ["RS256"],
    jwksUri: `https://login.microsoftonline.com/${tenantId}/discovery/v2.0/keys`,
    type: "JWT",
    ...options,
});

/** Keycloak. realm is the address of the realm, audience what its audience mapper adds for your service. */
export const keycloak = (realm, audience, options) => {
    const issuer = realm.replace(/\/+$/, "");
    return {
        name: "keycloak",
        issuer,
        audience,
        algorithms: ["RS256"],
        jwksUri: `${issuer}/protocol/openid-connect/certs`,
        type: "JWT",
        ...options,
    };
};
