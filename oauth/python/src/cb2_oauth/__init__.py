"""cb2 with OAuth and JWT.

Bridge does all of it and is what most programs need. Under it are three ways
that stand alone: Exchange swaps the JWT of a login provider for a cb2 token,
AccessTokens with introspect and key_list lets your own login server issue
cb2, and HandOut swaps a cb2 token for a JWT. docs/OAUTH.md says when to use
which.
"""

from .access_tokens import AccessTokens, Issued, KeyFinder, key_list, remote_keys
from .bridge import Bridge, SigningKey
from .draft import Change, Draft
from .errors import OAuthError
from .jwt_verifier import JwtIssuer, JwtVerifier, VerifiedJwt
from .providers import auth0, entra, google, keycloak
from .ways import EndpointAnswer, Exchange, HandOut, Service, Signing, introspect, token_endpoint

__all__ = [
    "AccessTokens",
    "Bridge",
    "Change",
    "Draft",
    "EndpointAnswer",
    "Exchange",
    "HandOut",
    "Issued",
    "JwtIssuer",
    "JwtVerifier",
    "KeyFinder",
    "OAuthError",
    "Service",
    "Signing",
    "SigningKey",
    "VerifiedJwt",
    "auth0",
    "entra",
    "google",
    "introspect",
    "key_list",
    "keycloak",
    "remote_keys",
    "token_endpoint",
]
