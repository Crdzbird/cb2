package cb2oauth

import "strings"

const entraLogin = "https://login.microsoftonline.com/"

func httpsAddress(text string) string {
	return "https://" + strings.TrimRight(strings.TrimPrefix(text, "https://"), "/")
}

// Google takes the ID tokens of Google for your client, to sign users in.
// scopes are what a user who signed in gets. Like those of the other
// providers, the result can be changed before it is used.
func Google(clientID string, scopes ...string) JWTIssuer {
	return JWTIssuer{
		Name: "google", Issuer: "https://accounts.google.com", Audience: clientID, Algorithms: []string{"RS256"},
		KeysAt: "https://www.googleapis.com/oauth2/v3/certs", Accepts: IDToken,
		Scopes: func(map[string]any) []string { return scopes },
	}
}

// Auth0 takes the access tokens of an Auth0 tenant, by its domain, for your
// API, by its identifier there.
func Auth0(domain, audience string) JWTIssuer {
	issuer := httpsAddress(domain) + "/"
	return JWTIssuer{
		Name: "auth0", Issuer: issuer, Audience: audience, Algorithms: []string{"RS256"},
		KeysAt: issuer + ".well-known/jwks.json", Type: "JWT",
	}
}

// Entra takes the access tokens of one tenant of Microsoft Entra for your
// API, by its client id there.
func Entra(tenantID, audience string) JWTIssuer {
	tenant := entraLogin + tenantID
	return JWTIssuer{
		Name: "entra", Issuer: tenant + "/v2.0", Audience: audience, Algorithms: []string{"RS256"},
		KeysAt: tenant + "/discovery/v2.0/keys", Type: "JWT",
	}
}

// Keycloak takes the access tokens of a realm, by its address, with the
// audience its mapper adds for your service.
func Keycloak(realm, audience string) JWTIssuer {
	issuer := strings.TrimRight(realm, "/")
	return JWTIssuer{
		Name: "keycloak", Issuer: issuer, Audience: audience, Algorithms: []string{"RS256"},
		KeysAt: issuer + "/protocol/openid-connect/certs", Type: "JWT",
	}
}
