"""cb2 with OAuth and JWT.

Three ways that stand alone: Exchange swaps the JWT of a login provider for
a cb2 token, AccessTokens with introspect and key_list lets your own login
server issue cb2, and HandOut swaps a cb2 token for a JWT. docs/OAUTH.md
says when to use which.
"""

from .access_tokens import AccessTokens, Issued, KeyFinder, key_list, remote_keys
from .errors import OAuthError
from .jwt_verifier import JwtIssuer, JwtVerifier, VerifiedJwt
from .ways import EndpointAnswer, Exchange, HandOut, Service, Signing, introspect, token_endpoint

__all__ = [
    "AccessTokens",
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
    "VerifiedJwt",
    "introspect",
    "key_list",
    "remote_keys",
    "token_endpoint",
]
