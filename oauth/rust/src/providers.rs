//! Login providers with what docs/OAUTH.md says about each filled in. The
//! methods of [`JwtIssuer`] change anything that is different for you.

use jsonwebtoken::Algorithm;

use crate::{JwtIssuer, KeySet};

fn rs256(name: &str, issuer: &str, audience: &str, keys: String) -> JwtIssuer {
    JwtIssuer::new(issuer, audience, [Algorithm::RS256], KeySet::At(keys)).name(name)
}

/// Google: its ID tokens, for your client, to sign users in. `scopes` is what
/// a user who signed in gets.
#[must_use]
pub fn google(client_id: &str, scopes: impl IntoIterator<Item = &'static str>) -> JwtIssuer {
    let keys = "https://www.googleapis.com/oauth2/v3/certs".to_owned();
    rs256("google", "https://accounts.google.com", client_id, keys).id_tokens(scopes)
}

/// Auth0: the domain of your tenant and the identifier of your API there.
#[must_use]
pub fn auth0(domain: &str, audience: &str) -> JwtIssuer {
    let issuer = format!("https://{}/", domain.trim_start_matches("https://").trim_end_matches('/'));
    rs256("auth0", &issuer, audience, format!("{issuer}.well-known/jwks.json")).token_type("JWT")
}

/// Microsoft Entra: one tenant you let in and the client id of your API there.
#[must_use]
pub fn entra(tenant_id: &str, audience: &str) -> JwtIssuer {
    let tenant = format!("https://login.microsoftonline.com/{tenant_id}");
    rs256("entra", &format!("{tenant}/v2.0"), audience, format!("{tenant}/discovery/v2.0/keys")).token_type("JWT")
}

/// Keycloak: the address of the realm and the audience its mapper adds for
/// your service.
#[must_use]
pub fn keycloak(realm: &str, audience: &str) -> JwtIssuer {
    let issuer = realm.trim_end_matches('/');
    rs256("keycloak", issuer, audience, format!("{issuer}/protocol/openid-connect/certs")).token_type("JWT")
}
