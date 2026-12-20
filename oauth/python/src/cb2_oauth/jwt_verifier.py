"""The access tokens of login providers, which are JWTs."""

from __future__ import annotations

import json
import math
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, TypeGuard

import jwt
from jwt.exceptions import PyJWTError

from ._remote import RemoteKeys
from ._scope import scope_names
from .access_tokens import now
from .errors import OAuthError

MAX_LENGTH = 16384
PARTS = 3
ALGORITHMS = frozenset(
    {"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"}
    | (jwt.algorithms.get_default_algorithms().keys() & {"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"})
)
ID_TOKEN_CLAIMS = ("nonce", "at_hash", "c_hash", "s_hash")
ACCESS_TOKEN = "at+jwt"  # noqa: S105
_jws = jwt.PyJWS()


@dataclass(frozen=True, kw_only=True)
class JwtIssuer:
    """A provider whose access tokens are accepted.

    issuer is its exact iss, audience the name of your service it writes
    into aud, algorithms the signatures accepted, such as ["RS256"]. Give
    its keys as jwks_uri or jwks. type is the typ of its access tokens.
    subject makes the subject of your token out of the claims; it is
    required with more than one issuer.
    """

    issuer: str
    audience: str
    algorithms: Sequence[str]
    jwks_uri: str | None = None
    jwks: Mapping[str, Any] | None = None
    type: str = ACCESS_TOKEN
    subject: Callable[[Mapping[str, Any]], str] | None = None


@dataclass(frozen=True)
class VerifiedJwt:
    """What a JWT that passed every check says."""

    claims: Mapping[str, Any]
    issuer: str
    subject: str
    client_id: str
    scope: list[str]


def _refuse(reason: str) -> OAuthError:
    return OAuthError("invalid_token", reason)


def _is_text(value: object) -> bool:
    return isinstance(value, str) and value != ""


def _is_time(value: object) -> TypeGuard[float]:
    return isinstance(value, int | float) and not isinstance(value, bool) and math.isfinite(value)


def _no_constant(name: str) -> None:
    raise ValueError(f"{name} is not JSON")


def _unverified(token: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """Header and claims, read before the signature is checked only to find out whose key to use."""
    if token.count(".") != PARTS - 1:
        raise _refuse("malformed")
    try:
        header = _jws.get_unverified_header(token)
        raw = _jws.decode_complete(token, options={"verify_signature": False})["payload"]
        payload = json.loads(raw, parse_constant=_no_constant)
    except (PyJWTError, ValueError, RecursionError) as cause:
        raise _refuse("malformed") from cause
    if not isinstance(payload, dict) or "crit" in header:
        raise _refuse("malformed")
    return header, payload


def _type_name(typ: object) -> str:
    """application/at+jwt and at+jwt are the same type."""
    return typ.lower().removeprefix("application/") if isinstance(typ, str) else ""


def _read(document: Any) -> dict[str, jwt.PyJWK]:
    found = {}
    for entry in document["keys"]:
        if "kid" not in entry or entry.get("use", "sig") != "sig":
            continue
        try:
            found[entry["kid"]] = jwt.PyJWK(entry)
        except PyJWTError:
            continue
    return found


class _Issuer:
    def __init__(self, given: JwtIssuer) -> None:
        if not given.issuer or not given.audience:
            raise ValueError("an issuer needs its name and the audience of your service")
        if (
            isinstance(given.algorithms, str)
            or not given.algorithms
            or not ALGORITHMS.issuperset(given.algorithms)
        ):
            raise ValueError(f"name the algorithms of {given.issuer}: {', '.join(sorted(ALGORITHMS))}")
        if (given.jwks is None) == (given.jwks_uri is None):
            raise ValueError(f"{given.issuer} needs either jwks or jwks_uri")
        self.given = given
        self.type = _type_name(given.type)
        self._local = None if given.jwks is None else _read(given.jwks)
        self._remote = None if given.jwks_uri is None else RemoteKeys(given.jwks_uri, _read)

    def find(self, key_id: str) -> jwt.PyJWK | None:
        if self._remote is not None:
            return self._remote.find(key_id)
        return (self._local or {}).get(key_id)


class JwtVerifier:
    """Checks the access tokens of the providers you name, in the order docs/OAUTH.md gives."""

    def __init__(
        self, issuers: Sequence[JwtIssuer], *, clock_skew: int = 0, clock: Callable[[], int] = now
    ) -> None:
        self._issuers = {given.issuer: _Issuer(given) for given in issuers}
        if not issuers or len(self._issuers) != len(issuers):
            raise ValueError("name each issuer once")
        if len(issuers) > 1 and any(given.subject is None for given in issuers):
            raise ValueError(
                "with more than one issuer each needs subject, "
                "so that no user of one is taken for a user of another"
            )
        self._skew = clock_skew
        self._clock = clock

    def verify(self, token: str, *, proof_checked: bool = False) -> VerifiedJwt:
        """What the JWT says. proof_checked: the caller checked the proof of a token tied to a client."""
        if not isinstance(token, str):
            raise _refuse("malformed")
        if len(token) > MAX_LENGTH:
            raise _refuse("too_large")
        header, payload = _unverified(token)
        name = payload.get("iss")
        issuer = self._issuers.get(name) if isinstance(name, str) else None
        if issuer is None:
            raise _refuse("unknown_issuer")
        self._signed(token, header, issuer)
        self._times(payload)
        return self._read(payload, issuer, proof_checked)

    def _signed(self, token: str, header: Mapping[str, Any], issuer: _Issuer) -> None:
        if header.get("alg") not in issuer.given.algorithms:
            raise _refuse("algorithm")
        if _type_name(header.get("typ")) != issuer.type:
            raise _refuse("type")
        key = issuer.find(str(header.get("kid")))
        if key is None or key.algorithm_name != header["alg"]:
            raise _refuse("signature")
        try:
            _jws.decode(token, key, algorithms=list(issuer.given.algorithms))
        except PyJWTError as cause:
            raise _refuse("signature") from cause

    def _times(self, payload: Mapping[str, Any]) -> None:
        at = self._clock()
        exp, nbf = payload.get("exp"), payload.get("nbf")
        if not _is_time(exp) or exp + self._skew <= at:
            raise _refuse("expired")
        if "nbf" in payload and (not _is_time(nbf) or nbf - self._skew > at):
            raise _refuse("not_yet_valid")

    def _read(self, payload: dict[str, Any], issuer: _Issuer, proof_checked: bool) -> VerifiedJwt:
        audiences = payload.get("aud")
        if issuer.given.audience not in (audiences if isinstance(audiences, list) else [audiences]):
            raise _refuse("audience")
        marked = payload.get("typ") == "ID" or any(name in payload for name in ID_TOKEN_CLAIMS)
        if issuer.type != ACCESS_TOKEN and marked:
            raise _refuse("id_token")
        clients = [payload[name] for name in ("client_id", "azp", "cid") if _is_text(payload.get(name))]
        if not _is_text(payload.get("sub")) or not clients:
            raise _refuse("missing_claim")
        if payload.get("cnf") is not None and not proof_checked:
            raise _refuse("sender_constrained")
        scope = payload.get("scope", payload.get("scp"))
        if isinstance(scope, list):
            scope = " ".join(name for name in scope if isinstance(name, str))
        subject = issuer.given.subject
        return VerifiedJwt(
            claims=payload,
            issuer=issuer.given.issuer,
            subject=subject(payload) if subject else payload["sub"],
            client_id=clients[0],
            scope=scope_names(scope if isinstance(scope, str) else None),
        )
