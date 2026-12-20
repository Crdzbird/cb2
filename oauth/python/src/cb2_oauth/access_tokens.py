"""OAuth access tokens in the cb2 format."""

from __future__ import annotations

import math
import time
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Protocol

from cb2 import Cb2Error, LocalKey, PublicKey, SecretKey, Token

from ._remote import RemoteKeys
from ._scope import scope_names
from .errors import OAuthError

IMPLICIT = b"cb2-oauth access token"
OWN = frozenset({"iss", "sub", "aud", "exp", "nbf", "iat", "jti", "cnf", "client_id", "scope"})
MISTAKES = frozenset({"argument", "rules_incomplete", "internal"})
AccessKey = LocalKey | SecretKey | PublicKey


class KeyFinder(Protocol):
    """Finds a key by the id a token names."""

    def find(self, key_id: str, /) -> AccessKey | None: ...


@dataclass(frozen=True)
class Issued:
    """A new token, its lifetime in seconds and its scope."""

    token: str
    expires_in: int
    scope: str


class _Keys:
    def __init__(self, keys: Sequence[AccessKey]) -> None:
        self._by_id = {key.key_id: key for key in keys if key.key_id is not None}
        if not keys or len(self._by_id) != len(keys):
            raise ValueError("every key needs an id of its own")

    def find(self, key_id: str, /) -> AccessKey | None:
        return self._by_id.get(key_id)


def now() -> int:
    """Unix seconds."""
    return int(time.time())


def _time_text(at: int) -> str:
    return datetime.fromtimestamp(at, timezone.utc).isoformat(timespec="seconds")


class AccessTokens:
    """Issues and checks OAuth access tokens.

    keys are the keys accepted, the first of them the one that issues: a
    LocalKey for cb2.local, a SecretKey for cb2.public. A service that only
    checks gives PublicKeys, or remote_keys().
    """

    def __init__(
        self,
        *,
        issuer: str,
        keys: Sequence[AccessKey] | KeyFinder,
        lifetime: int = 900,
        clock: Callable[[], int] = now,
    ) -> None:
        if not issuer:
            raise ValueError("an issuer is required")
        self.issuer = issuer
        self._keys: KeyFinder = _Keys(keys) if isinstance(keys, Sequence) else keys
        self._current = keys[0] if isinstance(keys, Sequence) else None
        self._lifetime = lifetime
        self._clock = clock
        self._publics: dict[str, PublicKey] = {}

    def issue(
        self,
        *,
        subject: str,
        client_id: str,
        audience: str,
        scope: str | None = None,
        lifetime: int | None = None,
        not_after: float = math.inf,
        cnf: str | None = None,
        claims: Mapping[str, Any] | None = None,
    ) -> Issued:
        """Makes an access token for one service. not_after is a time it may not outlive."""
        taken = OWN & (claims or {}).keys()
        if taken:
            raise ValueError(f"{min(taken)} is not a claim of your own")
        at = self._clock()
        end = at + (self._lifetime if lifetime is None else lifetime)
        if not_after < end:
            end = math.floor(not_after)
        if end <= at:
            raise OAuthError("invalid_token", "expired")
        names = " ".join(scope_names(scope))
        body: dict[str, Any] = {
            "iss": self.issuer,
            "sub": subject,
            "aud": audience,
            "exp": _time_text(end),
            "iat": _time_text(at),
            "jti": str(uuid.uuid4()),
        }
        if cnf:
            body["cnf"] = cnf
        body["client_id"] = client_id
        if names:
            body["scope"] = names
        return Issued(self._make({**body, **(claims or {})}), end - at, names)

    def _make(self, claims: Mapping[str, Any]) -> str:
        if isinstance(self._current, LocalKey):
            return Token.seal(self._current, claims, IMPLICIT)
        if isinstance(self._current, SecretKey):
            return Token.sign(self._current, claims, IMPLICIT)
        raise TypeError("these keys can check tokens and not issue them")

    def verify(
        self,
        token: str,
        *,
        audience: str | Sequence[str],
        scope: str | None = None,
        rules: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Opens an access token made for audience, which may be a list, and gives its claims.

        scope names what the token must allow. For a token tied to a client,
        rules has proof, request and proof_replay.
        """
        if not audience:
            raise ValueError("an audience is required")
        one = isinstance(audience, str)
        key = self._key(token)
        expected: dict[str, Any] = {k: v for k, v in (rules or {}).items() if k != "audience"}
        expected |= {"issuer": self.issuer, "now": self._clock()}
        expected |= {"allow_any_issuer": False, "allow_any_audience": not one}
        if one:
            expected["audience"] = audience
        claims = self._open(token, key, expected)
        if not one and claims["aud"] not in audience:
            raise OAuthError("invalid_token", "audience_mismatch")
        if scope is not None and not set(scope_names(scope)) <= set(scope_names(claims.get("scope"))):
            raise OAuthError("insufficient_scope", "scope")
        return claims

    def _key(self, token: str) -> AccessKey:
        try:
            key_id = Token.peek_key_id(token)
        except (Cb2Error, TypeError, ValueError) as cause:
            raise OAuthError("invalid_token", "invalid") from cause
        key = None if key_id is None else self._keys.find(key_id)
        if key is None:
            raise OAuthError("invalid_token", "invalid")
        return key

    def _open(self, token: str, key: AccessKey, rules: Mapping[str, Any]) -> dict[str, Any]:
        try:
            if isinstance(key, LocalKey):
                return dict(Token.open(token, key, rules, IMPLICIT))
            return dict(Token.verify(token, self._public(key), rules, IMPLICIT))
        except Cb2Error as cause:
            if cause.name in MISTAKES:
                raise
            raise OAuthError("invalid_token", cause.name) from cause

    def _public(self, key: SecretKey | PublicKey) -> PublicKey:
        if isinstance(key, PublicKey):
            return key
        key_id = str(key.key_id)
        if key_id not in self._publics:
            self._publics[key_id] = key.public_key()
        return self._publics[key_id]


def key_list(keys: Sequence[SecretKey | PublicKey]) -> dict[str, Any]:
    """The document with your public keys, for services that check cb2.public tokens. Serve it as JSON."""
    published = []
    for key in keys:
        half = key.public_key() if isinstance(key, SecretKey) else key
        if not isinstance(half, PublicKey):
            raise TypeError("only public keys can be published")
        published.append({"kid": key.key_id, "key": half.to_paserk()})
    return {"keys": published}


def _read(document: Any) -> dict[str, AccessKey]:
    found: dict[str, AccessKey] = {}
    for entry in document["keys"]:
        key = PublicKey.from_paserk(entry["key"])
        key.key_id = entry["kid"]
        found[entry["kid"]] = key
    return found


def remote_keys(address: str, *, clock: Callable[[], float] = time.monotonic) -> RemoteKeys[AccessKey]:
    """The keys behind the address of such a document."""
    return RemoteKeys(address, _read, clock)
