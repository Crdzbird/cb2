from __future__ import annotations

import json
import time
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from typing import Any, ClassVar
from urllib.parse import urlencode

import jwt
import pytest
from cb2 import LocalKey, SecretKey
from cryptography.hazmat.primitives.asymmetric import rsa

from cb2_oauth import (
    AccessTokens,
    Exchange,
    HandOut,
    JwtIssuer,
    JwtVerifier,
    OAuthError,
    Service,
    Signing,
    key_list,
    remote_keys,
    token_endpoint,
)

ISSUER = "https://login.example"
ME = "https://me.example"
PARTNER = "https://partner.example"
TYPE = "urn:ietf:params:oauth:token-type:"
PRIVATE = rsa.generate_private_key(public_exponent=65537, key_size=2048)
JWK: dict[str, Any] = {
    **jwt.algorithms.RSAAlgorithm.to_jwk(PRIVATE.public_key(), as_dict=True),
    "kid": "1",
    "alg": "RS256",
}
SIGNING = Signing(issuer=ME, key=PRIVATE, key_id="1", algorithm="RS256")


class Lists(BaseHTTPRequestHandler):
    hits: ClassVar[int] = 0
    down: ClassVar[bool] = False
    keys: ClassVar[dict[str, Any]] = {}

    def do_GET(self) -> None:
        Lists.hits += 1
        self.send_response(302 if self.path == "/moved" else 500 if Lists.down else 200)
        if self.path == "/moved":
            self.send_header("Location", "/jwks")
        self.end_headers()
        self.wfile.write(json.dumps({"keys": [JWK]} if self.path == "/jwks" else Lists.keys).encode())

    def log_message(self, format: str, *args: Any) -> None:
        return


@pytest.fixture
def base() -> Iterator[str]:
    Lists.hits, Lists.down = 0, False
    with ThreadingHTTPServer(("127.0.0.1", 0), Lists) as server:
        Thread(target=server.serve_forever, daemon=True).start()
        yield f"http://127.0.0.1:{server.server_port}"
        server.shutdown()


def make_jwt(kid: str = "1", **claims: Any) -> str:
    body = {
        "iss": ISSUER,
        "aud": "me",
        "sub": "user-1",
        "client_id": "web",
        "scope": "read write",
        "exp": time.time() + 600,
        **claims,
    }
    return jwt.encode(body, PRIVATE, algorithm="RS256", headers={"typ": "at+jwt", "kid": kid})


def provider(**options: Any) -> JwtIssuer:
    if "jwks_uri" not in options:
        options.setdefault("jwks", {"keys": [JWK]})
    return JwtIssuer(**{"issuer": ISSUER, "audience": "me", "algorithms": ["RS256"], **options})


def own() -> AccessTokens:
    return AccessTokens(issuer=ME, keys=[LocalKey.generate()])


def refusal(code: str, reason: str) -> Any:
    return pytest.raises(OAuthError, match=f"^{code}: {reason}$")


def test_made_up_key_names_do_not_fetch_the_list_again(base: str) -> None:
    jwts = JwtVerifier([provider(jwks_uri=f"{base}/jwks")])
    assert jwts.verify(make_jwt()).subject == "user-1"
    for number in range(5):
        with refusal("invalid_token", "signature"):
            jwts.verify(make_jwt(f"made-up-{number}"))
    assert Lists.hits == 1


def test_a_provider_that_is_down_is_no_fault_of_the_token(base: str) -> None:
    Lists.down = True
    with refusal("temporarily_unavailable", "keys"):
        JwtVerifier([provider(jwks_uri=f"{base}/jwks")]).verify(make_jwt())


def test_redirects_are_not_followed(base: str) -> None:
    with refusal("temporarily_unavailable", "keys"):
        JwtVerifier([provider(jwks_uri=f"{base}/moved")]).verify(make_jwt())


@pytest.mark.parametrize(
    "options",
    [
        {"algorithms": ["HS256"]},
        {"algorithms": ["none"]},
        {"algorithms": []},
        {"accepts": "jwt"},
        {"scopes": ["admin"]},
        {"algorithms": "RS256"},
        {"audience": ""},
        {"jwks": None},
        {"jwks_uri": "http://login.example/jwks"},
        {"jwks_uri": "file:///etc/passwd"},
    ],
)
def test_what_is_unsafe_is_refused_at_the_start(options: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        JwtVerifier([provider(**options)])


def test_two_issuers_need_a_mapping() -> None:
    with pytest.raises(ValueError, match="subject"):
        JwtVerifier([provider(), provider(issuer="https://other.example")])


def test_a_token_tied_to_a_client_needs_the_word_of_the_caller() -> None:
    exchange = Exchange(jwts=JwtVerifier([provider()]), tokens=own(), audiences=["orders"])
    tied = make_jwt(cnf={"jkt": "x"})
    with refusal("invalid_token", "sender_constrained"):
        exchange.exchange(tied, audience="orders")
    assert exchange.exchange(tied, audience="orders", proof_checked=True).token


def test_services_follow_a_change_of_keys(base: str) -> None:
    first, second = SecretKey.generate(), SecretKey.generate()
    Lists.keys = key_list([first])
    at = [0.0]
    service = AccessTokens(issuer=ME, keys=remote_keys(f"{base}/keys", clock=lambda: at[0]))

    def by(*keys: SecretKey) -> str:
        return AccessTokens(issuer=ME, keys=keys).issue(subject="u", client_id="web", audience="orders").token

    assert service.verify(by(first), audience="orders")["sub"] == "u"
    with refusal("invalid_token", "invalid"):
        service.verify(by(second), audience="orders")
    assert Lists.hits == 1
    Lists.keys = key_list([second, first])
    at[0] = 31
    assert service.verify(by(second), audience="orders")["sub"] == "u"
    assert service.verify(by(first), audience="orders")["sub"] == "u"
    with pytest.raises(TypeError):
        service.issue(subject="u", client_id="web", audience="orders")


def test_hand_out() -> None:
    tokens = own()
    way = HandOut(
        tokens=tokens, accepts=["orders"], signing=SIGNING, audiences={PARTNER: Service(scopes=["read"])}
    )
    old = tokens.issue(subject="u", client_id="web", audience="orders", scope="read write", lifetime=100)
    made = way.exchange(old.token, audience=PARTNER)
    claims = jwt.decode(made.token, PRIVATE.public_key(), algorithms=["RS256"], audience=PARTNER, issuer=ME)
    assert (claims["sub"], claims["client_id"], claims["scope"]) == ("u", "web", "read")
    assert claims["exp"] <= time.time() + 100
    assert jwt.get_unverified_header(made.token)["typ"] == "at+jwt"
    elsewhere = tokens.issue(subject="u", client_id="web", audience="billing").token
    with refusal("invalid_token", "audience_mismatch"):
        way.exchange(elsewhere, audience=PARTNER)


def test_token_endpoint() -> None:
    tokens = own()
    exchange = Exchange(jwts=JwtVerifier([provider()]), tokens=tokens, audiences=["orders"])
    hand_out = HandOut(tokens=tokens, accepts=["orders"], signing=SIGNING, audiences=[PARTNER])
    form = {
        "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
        "subject_token": make_jwt(),
        "subject_token_type": f"{TYPE}jwt",
        "audience": "orders",
        "scope": "read",
    }
    answer = token_endpoint(urlencode(form), exchange=exchange, hand_out=hand_out)
    assert (answer.status, answer.body["scope"]) == (200, "read")
    back = {
        **form,
        "subject_token": answer.body["access_token"],
        "subject_token_type": f"{TYPE}access_token",
        "requested_token_type": f"{TYPE}jwt",
        "audience": PARTNER,
    }
    assert token_endpoint(back, exchange=exchange, hand_out=hand_out).body["access_token"].startswith("eyJ")
    for change, error in [
        ({"subject_token": "nonsense"}, "invalid_grant"),
        ({"subject_token_type": f"{TYPE}id_token"}, "invalid_grant"),
        ({"audience": "billing"}, "invalid_target"),
        ({"scope": "admin"}, "invalid_scope"),
        ({"grant_type": "password"}, "invalid_request"),
        ({"actor_token": "x"}, "invalid_request"),
        ({"resource": "orders"}, "invalid_request"),
        ({"requested_token_type": f"{TYPE}refresh_token"}, "invalid_request"),
    ]:
        assert token_endpoint({**form, **change}, exchange=exchange, hand_out=hand_out).body == {
            "error": error
        }
    twice = f"{urlencode(form)}&scope=admin"
    assert token_endpoint(twice, exchange=exchange).body == {"error": "invalid_request"}
    assert token_endpoint(form, hand_out=hand_out).body == {"error": "invalid_request"}


def test_claims_of_your_own_cannot_replace_those_of_the_token() -> None:
    for name in ("sub", "scope", "aud"):
        with pytest.raises(ValueError, match=name):
            own().issue(subject="u", client_id="web", audience="orders", claims={name: "x"})


def test_rules_cannot_turn_off_the_issuer_and_the_audience() -> None:
    tokens = own()
    token = tokens.issue(subject="u", client_id="web", audience="billing").token
    with refusal("invalid_token", "audience_mismatch"):
        tokens.verify(token, audience="orders", rules={"allow_any_audience": True, "allow_any_issuer": True})


def test_a_token_that_lacks_a_scope() -> None:
    tokens = own()
    token = tokens.issue(subject="u", client_id="web", audience="orders", scope="read").token
    with refusal("insufficient_scope", "scope"):
        tokens.verify(token, audience="orders", scope="write")
