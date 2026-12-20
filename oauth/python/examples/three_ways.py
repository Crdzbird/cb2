"""The three ways of cb2-oauth, one after the other. Run it with: python examples/three_ways.py"""

from collections.abc import Callable, Mapping
from typing import Any

from cb2 import LocalKey
from cryptography.hazmat.primitives.asymmetric.ec import SECP256R1, generate_private_key
from login_provider import LoginProvider, read_jwt

from cb2_oauth import (
    AccessTokens,
    Exchange,
    HandOut,
    JwtIssuer,
    JwtVerifier,
    OAuthError,
    Signing,
    introspect,
    token_endpoint,
)


def say(kind: str, claims: Mapping[str, Any]) -> str:
    return f"{kind} from {claims['iss']}: {claims['sub']}, for {claims['aud']}, may {claims['scope']}"


def refusal(call: Callable[[], object]) -> str:
    try:
        call()
    except OAuthError as error:
        return f"refused, {error.reason}"
    return "accepted"


provider = LoginProvider()

print("Way 1: the JWT of a login provider becomes a cb2 token of yours")
tokens = AccessTokens(issuer="https://me.example", keys=[LocalKey.generate()])
login = JwtIssuer(issuer="https://login.example", audience="my-api", algorithms=["ES256"], jwks=provider.keys)
exchange = Exchange(jwts=JwtVerifier([login]), tokens=tokens, audiences=["orders", "billing"])

jwt = provider.sign_in("ana")
ana = exchange.exchange(jwt, audience="orders", scope="read")
opened = tokens.verify(ana.token, audience="orders", scope="read")
print("  in: ", say("JWT", read_jwt(jwt)))
print("  out:", say("cb2", opened))
print("  orders opens it:  welcome", opened["sub"])
print("  billing opens it:", refusal(lambda: tokens.verify(ana.token, audience="billing")))
forged = LoginProvider().sign_in("ana")
print("  a forged JWT:    ", refusal(lambda: exchange.exchange(forged, audience="orders")))

print("\nWay 2: your own login server issues cb2")
ben = tokens.issue(subject="ben", client_id="web", audience="orders", scope="read")
print("  out:", say("cb2", tokens.verify(ben.token, audience="orders")))
orders = introspect(tokens, ben.token, audience="orders")
billing = introspect(tokens, ben.token, audience="billing")
answer = f"active, {orders['sub']} may {orders['scope']}" if orders["active"] else "not active"
print("  orders asks about it: ", answer)
print("  billing asks about it:", "active" if billing["active"] else "not active")

print("\nWay 3: a cb2 token becomes a JWT for an outside service")
signing = Signing(
    issuer="https://me.example", key=generate_private_key(SECP256R1()), key_id="me-1", algorithm="ES256"
)
hand_out = HandOut(tokens=tokens, accepts=["orders"], signing=signing, audiences=["https://partner.example"])
out = hand_out.exchange(ana.token, audience="https://partner.example")
print("  in: ", say("cb2", opened))
print("  out:", say("JWT", read_jwt(out.token)))

print("\nWay 1 as a request to a token endpoint")
form = {
    "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
    "subject_token": jwt,
    "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
}
good = token_endpoint({**form, "audience": "orders"}, exchange=exchange)
bad = token_endpoint({**form, "audience": "payroll"}, exchange=exchange)
print(f"  for orders:  {good.status}, {good.body['token_type']} {good.body['access_token'][:9]}")
print(f"  for payroll: {bad.status}, {bad.body['error']}")
