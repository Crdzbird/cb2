"""Bridge: both directions, changes on the way, and what a change cannot do."""

import time
from collections.abc import Callable, Mapping
from datetime import datetime
from typing import Any

import jwt
import pytest
from cb2 import LocalKey, SecretKey
from cryptography.hazmat.primitives.asymmetric.ec import SECP256R1, generate_private_key
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

from cb2_oauth import (
    Bridge,
    Change,
    Draft,
    JwtIssuer,
    JwtVerifier,
    OAuthError,
    SigningKey,
    auth0,
    entra,
    google,
    keycloak,
)

ME = "https://me.example"
PARTNER = "https://partner.example"
PRIVATE = generate_private_key(SECP256R1())
PEM = PRIVATE.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()).decode()
LOGIN = generate_private_key(SECP256R1())


def login_keys() -> dict[str, Any]:
    key = jwt.algorithms.ECAlgorithm.to_jwk(LOGIN.public_key(), as_dict=True)
    return {"keys": [{**key, "kid": "login-1", "alg": "ES256"}]}


def signed(private: Any = LOGIN) -> str:
    claims = {
        "iss": "https://login.example",
        "aud": "my-api",
        "sub": "ana",
        "client_id": "web",
        "scope": "read write",
        "exp": int(time.time()) + 600,
    }
    return jwt.encode(claims, private, algorithm="ES256", headers={"typ": "at+jwt", "kid": "login-1"})


def bridge(**options: Any) -> Bridge:
    login = JwtIssuer(
        name="login",
        issuer="https://login.example",
        audience="my-api",
        algorithms=["ES256"],
        jwks=login_keys(),
    )
    settings = {
        "issuer": ME,
        "key": LocalKey.generate().to_paserk(),
        "trust": [login],
        "services": ["orders", "billing"],
        "partners": [PARTNER],
        "signing": SigningKey(PEM, "me-1", "ES256"),
    }
    return Bridge(**{**settings, **options})


def read_out(own: Bridge, token: str) -> dict[str, Any]:
    key = jwt.PyJWK(own.jwks()["keys"][0])
    return dict(jwt.decode(token, key, algorithms=["ES256"], audience=PARTNER, issuer=ME))


def left(claims: Mapping[str, Any]) -> float:
    return datetime.fromisoformat(claims["exp"]).timestamp() - time.time()


def test_there_and_back() -> None:
    own = bridge()
    token = own.from_jwt(f"Bearer {signed()}", "orders", scope="read")
    claims = own.open(f"bearer {token}", "orders", scope="read")
    assert (claims["sub"], claims["scope"], claims["client_id"]) == ("login|ana", "read", "web")
    out = read_out(own, own.to_jwt(token, PARTNER))
    assert (out["sub"], out["scope"]) == ("login|ana", "read")
    assert "d" not in own.jwks()["keys"][0]


def test_a_function_changes_a_token_in_either_direction() -> None:
    seen = []

    def every(draft: Draft, old: Mapping[str, Any]) -> None:
        seen.append((draft.kind, old["sub"]))
        draft.claims["tenant"] = "acme"

    def this_one(draft: Draft, _: Mapping[str, Any]) -> None:
        draft.subject = "user-1"
        draft.scope = ["read", "print"]
        draft.lifetime = 60
        draft.claims["role"] = "admin"

    own = bridge(change=every)
    token = own.from_jwt(signed(), "orders", change=this_one)
    claims = own.open(token, "orders", scope="read print")
    assert (claims["sub"], claims["tenant"], claims["role"]) == ("user-1", "acme", "admin")
    assert left(claims) <= 60
    made = own.to_jwt(token, PARTNER, change=lambda draft, old: draft.claims.update(role=old["role"]))
    out = read_out(own, made)
    assert (out["tenant"], out["role"]) == ("acme", "admin")
    assert seen == [("cb2", "ana"), ("jwt", "user-1")]


def test_a_cb2_token_becomes_another_and_never_lives_longer() -> None:
    own = bridge()
    token = own.issue("ben", "orders", scope="read write", lifetime=100, claims={"role": "ops"})

    def refund(draft: Draft, _: Mapping[str, Any]) -> None:
        draft.lifetime = 9_999
        draft.claims["reason"] = "refund"

    claims = own.open(own.change(token, "billing", refund, scope="read"), "billing")
    assert (claims["sub"], claims["scope"], claims["role"], claims["reason"]) == (
        "ben",
        "read",
        "ops",
        "refund",
    )
    assert left(claims) <= 100
    tied = own.issue("ben", "orders", cnf=LocalKey.generate().to_paserk())
    with pytest.raises(OAuthError, match="missing_proof"):
        own.change(tied, "orders")


def test_what_a_change_cannot_do() -> None:
    own = bridge()

    def puts(name: str) -> Change:
        return lambda draft, _: draft.claims.update({name: "x"})

    for name in ("iss", "aud", "exp", "sub", "cnf"):
        with pytest.raises(ValueError, match="not a claim of your own"):
            own.from_jwt(signed(), "orders", change=puts(name))

    def all_of_it(draft: Draft, old: Any) -> None:
        old["exp"] = "2099-01-01T00:00:00Z" if draft.kind == "jwt" or "origin" in old else 4_000_000_000
        draft.audience, draft.kind, draft.lifetime = "billing", "jwt", 999_999

    token = own.from_jwt(signed(), "orders", change=all_of_it)
    claims = own.open(token, "orders")
    assert left(claims) <= 600
    assert own.open(own.change(token, "billing", all_of_it), "billing")["exp"] == claims["exp"]
    assert read_out(own, own.to_jwt(token, PARTNER, change=all_of_it))["exp"] <= time.time() + 600
    with pytest.raises(ValueError, match="not a claim of your own"):
        own.to_jwt(token, PARTNER, change=lambda draft, _: draft.claims.update(aud="x"))
    with pytest.raises(ValueError, match="subject"):
        own.from_jwt(signed(), "orders", change=lambda draft, _: setattr(draft, "subject", ""))


def test_refusals_have_a_status_to_answer_with() -> None:
    own = bridge()
    token = own.issue("ben", "orders", scope="read")
    calls: list[tuple[Callable[[], object], str, int]] = [
        (lambda: own.open(token, "billing"), "audience_mismatch", 401),
        (lambda: own.open(token, "orders", scope="write"), "scope", 403),
        (lambda: own.open(None, "orders"), "invalid", 401),
        (lambda: own.to_jwt(token, "https://stranger.example"), "audience", 400),
        (lambda: own.issue("ben", "payroll"), "audience", 400),
        (lambda: own.from_jwt(signed(generate_private_key(SECP256R1())), "orders"), "signature", 401),
    ]
    for call, reason, status in calls:
        with pytest.raises(OAuthError) as refusal:
            call()
        assert (refusal.value.reason, refusal.value.status) == (reason, status)


def test_the_token_endpoint_goes_both_ways() -> None:
    own = bridge(change=lambda draft, _: draft.claims.update(via="endpoint"))
    kind = "urn:ietf:params:oauth:token-type:"
    form = {
        "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
        "subject_token_type": f"{kind}access_token",
    }
    made = own.answer({**form, "subject_token": signed(), "audience": "orders"}).body["access_token"]
    assert own.open(made, "orders")["via"] == "endpoint"
    back = {"subject_token": made, "audience": PARTNER, "requested_token_type": f"{kind}jwt"}
    assert own.answer({**form, **back}).status == 200
    assert own.introspect(made, "billing") == {"active": False}
    assert own.introspect(made, "orders")["sub"] == "login|ana"


def test_keys_change_and_pairs_publish_their_halves() -> None:
    old, recent = SecretKey.generate().to_paserk(), SecretKey.generate().to_paserk()
    token = bridge(key=old).issue("ben", "orders")
    own = bridge(key=[recent, old])
    assert own.open(token, "orders")["sub"] == "ben"
    assert len(own.public_keys()["keys"]) == 2
    wrongs: list[dict[str, Any]] = [{"key": "secret"}, {"key": None}, {"partners": None}, {"services": []}]
    for wrong in wrongs:
        with pytest.raises(ValueError, match=r"key|partners|services"):
            bridge(**wrong)
    with pytest.raises(ValueError, match="trust"):
        bridge(trust=[]).from_jwt("x", "orders")


def test_the_providers_have_the_settings_of_the_document() -> None:
    tenant = "3b2c1d4e-0000-4000-8000-000000000000"
    issuers = [
        google("1234.apps.googleusercontent.com", scopes=["read"]),
        auth0("me.eu.auth0.com", "api"),
        entra(tenant, "api"),
        keycloak("https://login.example/realms/main/", "api"),
    ]
    assert [(one.name, one.issuer) for one in issuers] == [
        ("google", "https://accounts.google.com"),
        ("auth0", "https://me.eu.auth0.com/"),
        ("entra", f"https://login.microsoftonline.com/{tenant}/v2.0"),
        ("keycloak", "https://login.example/realms/main"),
    ]
    JwtVerifier(issuers)
    assert auth0("https://me.eu.auth0.com/", "api", type="at+jwt").type == "at+jwt"
    first, second = keycloak("https://a.example/realms/x", "api"), "https://b.example/realms/x"
    with pytest.raises(ValueError, match="name of its own"):
        JwtVerifier([first, keycloak(second, "api")])
    JwtVerifier([first, keycloak(second, "api", name="staff")])
