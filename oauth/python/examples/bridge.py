"""Tokens in both directions, and changed on the way. Run it with: python examples/bridge.py"""

from collections.abc import Callable, Mapping
from typing import Any

from cb2 import LocalKey
from cryptography.hazmat.primitives.asymmetric.ec import SECP256R1, generate_private_key
from login_provider import LoginProvider, read_jwt

from cb2_oauth import Bridge, Draft, JwtIssuer, OAuthError, SigningKey

PARTNER = "https://partner.example"
provider = LoginProvider()

# Once, when your server starts. A real provider is one line:
# keycloak("https://login.example/realms/main", "my-api")
bridge = Bridge(
    issuer="https://me.example",
    key=LocalKey.generate().to_paserk(),
    trust=[
        JwtIssuer(
            name="login",
            issuer="https://login.example",
            audience="my-api",
            algorithms=["ES256"],
            jwks=provider.keys,
        )
    ],
    services=["orders", "billing"],
    partners=[PARTNER],
    signing=SigningKey(generate_private_key(SECP256R1()), "me-1", "ES256"),
)


def say(kind: str, claims: Mapping[str, Any]) -> None:
    role = f", role {claims['role']}" if "role" in claims else ""
    print(f"  {kind} from {claims['iss']}: {claims['sub']}, for {claims['aud']}, may {claims['scope']}{role}")


def refusal(call: Callable[[], object]) -> str:
    try:
        call()
    except OAuthError as error:
        return f"refused, {error.reason}"
    return "accepted"


print("The JWT of a login provider becomes a cb2 token of yours")
jwt = provider.sign_in("ana")
token = bridge.from_jwt(jwt, "orders", scope="read")
say("in:  JWT", read_jwt(jwt))
say("out: cb2", bridge.open(token, "orders"))
print("  billing opens it:", refusal(lambda: bridge.open(token, "billing")))
forged = LoginProvider().sign_in("ana")
print("  a forged JWT:    ", refusal(lambda: bridge.from_jwt(forged, "orders")))

print("\nThe same, changed on the way")


def promote(draft: Draft, _: Mapping[str, Any]) -> None:
    draft.subject = "user-1"
    draft.scope = ["read", "print"]
    draft.claims["role"] = "admin"


changed = bridge.from_jwt(jwt, "orders", change=promote)
say("out: cb2", bridge.open(changed, "orders"))

print("\nA cb2 token becomes a JWT for a partner, changed on the way")


def for_partner(draft: Draft, old: Mapping[str, Any]) -> None:
    draft.claims["role"] = "buyer" if old["role"] == "admin" else "guest"


say("out: JWT", read_jwt(bridge.to_jwt(changed, PARTNER, scope="read", change=for_partner)))

print("\nA cb2 token becomes one for another service")


def audit(draft: Draft, _: Mapping[str, Any]) -> None:
    draft.claims["role"] = "auditor"


say("out: cb2", bridge.open(bridge.change(changed, "billing", audit, scope="read"), "billing"))

print("\nYour own login makes a cb2 token")
ben = bridge.issue("ben", "orders", scope="read")
say("out: cb2", bridge.open(f"Bearer {ben}", "orders"))
print("  orders asks about it: ", "active" if bridge.introspect(ben, "orders")["active"] else "not active")
print("  billing asks about it:", "active" if bridge.introspect(ben, "billing")["active"] else "not active")

print("\nA request to your token endpoint")
form = {
    "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
    "subject_token": jwt,
    "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
}
good = bridge.answer({**form, "audience": "orders"})
bad = bridge.answer({**form, "audience": "payroll"})
print(f"  for orders:  {good.status}, {good.body['token_type']} {good.body['access_token'][:9]}")
print(f"  for payroll: {bad.status}, {bad.body['error']}")
