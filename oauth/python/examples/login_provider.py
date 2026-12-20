"""Stands in for Google, Auth0, Entra or Keycloak, so that the example runs without an account.

A real provider signs the user in, makes the JWT and publishes its keys; your
server does none of this.
"""

import json
import time
from typing import Any

import jwt
from cryptography.hazmat.primitives.asymmetric.ec import SECP256R1, generate_private_key


class LoginProvider:
    def __init__(self) -> None:
        self._private = generate_private_key(SECP256R1())
        public = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(self._private.public_key()))
        self.keys = {"keys": [{**public, "kid": "login-1", "alg": "ES256"}]}

    def sign_in(self, user: str) -> str:
        claims = {
            "iss": "https://login.example",
            "aud": "my-api",
            "sub": user,
            "client_id": "web",
            "scope": "read write",
            "exp": int(time.time()) + 600,
        }
        headers = {"typ": "at+jwt", "kid": "login-1"}
        return jwt.encode(claims, self._private, algorithm="ES256", headers=headers)


def read_jwt(token: str) -> dict[str, Any]:
    """The claims, unchecked, only to show them."""
    return dict(jwt.decode(token, options={"verify_signature": False}))
