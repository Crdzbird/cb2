"""Real tokens of a Keycloak server through the exchange.

usage: ../keycloak/run.sh python tests/keycloak.py
"""

import json
import os
from pathlib import Path

import pytest
from cb2 import LocalKey

from cb2_oauth import AccessTokens, Exchange, JwtIssuer, JwtVerifier, OAuthError

ISSUER = os.environ["ISSUER"]
FROM = json.loads(Path(os.environ["TOKENS"]).read_text())
TOKENS = AccessTokens(issuer="https://me.example", keys=[LocalKey.generate()])


def exchange_for(kind: str) -> Exchange:
    provider = JwtIssuer(
        issuer=ISSUER,
        audience="my-api",
        algorithms=["RS256"],
        jwks_uri=f"{ISSUER}/protocol/openid-connect/certs",
        type=kind,
    )
    return Exchange(
        jwts=JwtVerifier([provider]), tokens=TOKENS, audiences=["orders"], copy=["preferred_username"]
    )


for kind, client in [("JWT", "web"), ("at+jwt", "rfc9068")]:
    exchange = exchange_for(kind)
    issued = exchange.exchange(FROM[client]["access_token"], audience="orders")
    claims = TOKENS.verify(issued.token, audience="orders", scope="openid")
    assert (claims["preferred_username"], claims["origin"]["iss"]) == ("ana", ISSUER)
    with pytest.raises(OAuthError, match="invalid_token"):
        exchange.exchange(FROM[client]["id_token"], audience="orders")
    print(f"{kind}: exchanged for {claims['client_id']}; its ID token is refused")
for kind, client, reason in [("JWT", "no_audience", "audience"), ("at+jwt", "web", "type")]:
    with pytest.raises(OAuthError, match=reason):
        exchange_for(kind).exchange(FROM[client]["access_token"], audience="orders")
print("a token without your audience, and one of the wrong type, are refused")
