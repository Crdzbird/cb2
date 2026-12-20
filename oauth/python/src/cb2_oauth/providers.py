"""Login providers with what docs/OAUTH.md says about each filled in. options are those of JwtIssuer."""

from __future__ import annotations

from typing import Any

from .jwt_verifier import JwtIssuer


def _issuer(settings: dict[str, Any], options: dict[str, Any]) -> JwtIssuer:
    if "jwks" in options:
        settings.pop("jwks_uri")
    return JwtIssuer(**{"algorithms": ["RS256"], "type": "JWT", **settings, **options})


def _address(text: str) -> str:
    return "https://" + text.removeprefix("https://").rstrip("/")


def google(client_id: str, **options: Any) -> JwtIssuer:
    """Google: its ID tokens, for your client. scopes is what a user who signed in gets."""
    settings = {
        "name": "google",
        "issuer": "https://accounts.google.com",
        "audience": client_id,
        "jwks_uri": "https://www.googleapis.com/oauth2/v3/certs",
        "accepts": "id_token",
    }
    return _issuer(settings, options)


def auth0(domain: str, audience: str, **options: Any) -> JwtIssuer:
    """Auth0: the domain of your tenant and the identifier of your API there."""
    issuer = _address(domain)
    settings = {
        "name": "auth0",
        "issuer": f"{issuer}/",
        "audience": audience,
        "jwks_uri": f"{issuer}/.well-known/jwks.json",
    }
    return _issuer(settings, options)


def entra(tenant_id: str, audience: str, **options: Any) -> JwtIssuer:
    """Microsoft Entra: one tenant you let in and the client id of your API there."""
    tenant = f"https://login.microsoftonline.com/{tenant_id}"
    settings = {
        "name": "entra",
        "issuer": f"{tenant}/v2.0",
        "audience": audience,
        "jwks_uri": f"{tenant}/discovery/v2.0/keys",
    }
    return _issuer(settings, options)


def keycloak(realm: str, audience: str, **options: Any) -> JwtIssuer:
    """Keycloak: the address of the realm and the audience its mapper adds for your service."""
    issuer = realm.rstrip("/")
    settings = {
        "name": "keycloak",
        "issuer": issuer,
        "audience": audience,
        "jwks_uri": f"{issuer}/protocol/openid-connect/certs",
    }
    return _issuer(settings, options)
