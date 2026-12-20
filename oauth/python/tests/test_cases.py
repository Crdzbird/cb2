"""The cases every implementation of docs/OAUTH.md answers the same way."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any

import jwt
import pytest
from cb2 import LocalKey, PublicKey

from cb2_oauth import AccessTokens, Exchange, JwtIssuer, JwtVerifier, OAuthError, Service, introspect

CASES = json.loads((Path(__file__).parents[2] / "vectors/cases.json").read_text())
Case = dict[str, Any]


def clock() -> int:
    return int(CASES["now"])


def issuer(case: Case) -> JwtIssuer:
    options = {name: value for name, value in case.items() if name not in ("subject_prefix", "needs")}
    return JwtIssuer(**options, subject=lambda claims: f"{case['subject_prefix']}{claims['sub']}")


JWTS = JwtVerifier([issuer(case) for case in CASES["issuers"]], clock=clock)
TOKENS = AccessTokens(
    issuer="https://me.example",
    keys=[
        LocalKey.from_paserk(CASES["access_tokens"]["local_key"]),
        PublicKey.from_paserk(CASES["access_tokens"]["public_key"]),
    ],
    clock=clock,
)
EXCHANGE = Exchange(
    jwts=JWTS,
    tokens=TOKENS,
    audiences={name: Service(**options) for name, options in CASES["services"].items()},
    copy=["email"],
)


def named(case: Case) -> str:
    return str(case["name"])


@pytest.mark.parametrize("case", CASES["jwts"], ids=named)
def test_jwt(case: Case) -> None:
    if "refused" in case:
        with pytest.raises(OAuthError) as caught:
            JWTS.verify(case["token"], **case.get("checks", {}))
        assert (caught.value.code, caught.value.reason) == ("invalid_token", case["refused"])
        return
    found = JWTS.verify(case["token"], **case.get("checks", {}))
    said = {"subject": found.subject, "client_id": found.client_id, "scope": found.scope}
    assert said == case["accepted"]


@pytest.mark.parametrize("case", CASES["exchange"], ids=named)
def test_exchange(case: Case) -> None:
    token = next(entry["token"] for entry in CASES["jwts"] if entry["name"] == case["jwt"])
    if "error" in case:
        with pytest.raises(OAuthError) as caught:
            EXCHANGE.exchange(token, audience=case["audience"], scope=case.get("asked"))
        assert caught.value.code == case["error"]
        return
    made = EXCHANGE.exchange(token, audience=case["audience"], scope=case.get("asked"))
    assert (made.expires_in, made.scope) == (case["expires_in"], case["scope"])
    claims = TOKENS.verify(made.token, audience=case["audience"])
    old = jwt.decode(token, options={"verify_signature": False})
    assert claims["origin"] == {name: old[name] for name in ("iss", "jti") if name in old}
    assert claims["email"] == "user@example.com"
    assert datetime.fromisoformat(claims["exp"]).timestamp() == clock() + case["expires_in"]


@pytest.mark.parametrize("case", CASES["access_tokens"]["tokens"], ids=named)
def test_access_token(case: Case) -> None:
    if "refused" in case:
        assert introspect(TOKENS, case["token"], audience="orders") == {"active": False}
        with pytest.raises(OAuthError) as caught:
            TOKENS.verify(case["token"], audience="orders")
        assert (caught.value.code, caught.value.reason) == ("invalid_token", case["refused"])
        return
    claims = TOKENS.verify(case["token"], audience=case["claims"]["audience"], scope="read")
    for name in ("sub", "client_id", "scope", "exp"):
        assert claims[name] == case["claims"][name]
    assert introspect(TOKENS, case["token"], audience="orders")["exp"] == clock() + 900
