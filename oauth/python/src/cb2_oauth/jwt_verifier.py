"""The access tokens of login providers, which are JWTs."""

from __future__ import annotations

import contextlib
import json
import math
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal, TypeGuard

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
CLIENT_CLAIMS = ("client_id", "azp", "appid", "cid")
ACCESS_TOKEN = "at+jwt"  # noqa: S105
ANY_TENANT = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")
Kind = Literal["access_token", "id_token"]
Scopes = Sequence[str] | Callable[[Mapping[str, Any]], Sequence[str]]
_jws = jwt.PyJWS()


@dataclass(frozen=True, kw_only=True)
class JwtIssuer:
    """A provider whose tokens are accepted.

    issuer is its exact iss, audience what it writes into aud: the name of
    your service, or for ID tokens the id of your client. algorithms are the
    signatures accepted, such as ["RS256"]. Give its keys as jwks_uri or
    jwks. accepts says which of its tokens are taken; "id_token" is for
    signing in. type is their typ, by default at+jwt, and JWT for ID tokens.
    name goes before its users, as in google|123, so that no user of one
    provider is taken for one of another. subject makes the subject of your
    token itself. With more than one issuer each needs one of the two.

    For ID tokens only: clients are other clients of yours that may stand in
    azp, such as a phone app, and scopes is what a user who signed in gets.
    """

    issuer: str
    audience: str
    algorithms: Sequence[str]
    jwks_uri: str | None = None
    jwks: Mapping[str, Any] | None = None
    accepts: Kind = "access_token"
    type: str | None = None
    name: str | None = None
    subject: Callable[[Mapping[str, Any]], str] | None = None
    clients: Sequence[str] = ()
    scopes: Scopes = ()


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


def _key_is_for(owner: object, issuer: str) -> bool:
    """Whether a key that says whose it is belongs to this issuer.

    {tenantid} stands for any tenant of Microsoft Entra.
    """
    if owner is None or owner == issuer:
        return True
    before, any_tenant, after = str(owner).partition("{tenantid}")
    if not any_tenant or not issuer.startswith(before) or not issuer.endswith(after):
        return False
    return ANY_TENANT.fullmatch(issuer[len(before) : len(issuer) - len(after)]) is not None


def _reader(issuer: str) -> Callable[[Any], dict[str, jwt.PyJWK]]:
    """Reads the keys for signatures of this issuer from a JSON Web Key Set."""

    def read(document: Any) -> dict[str, jwt.PyJWK]:
        found = {}
        for entry in document["keys"]:
            usable = "kid" in entry and entry.get("use", "sig") == "sig"
            if usable and _key_is_for(entry.get("issuer"), issuer):
                with contextlib.suppress(PyJWTError):
                    found[entry["kid"]] = jwt.PyJWK(entry)
        return found

    return read


class _Issuer:
    def __init__(self, given: JwtIssuer) -> None:
        if not given.issuer or not given.audience:
            raise ValueError("an issuer needs its name and an audience")
        if (
            isinstance(given.algorithms, str)
            or not given.algorithms
            or not ALGORITHMS.issuperset(given.algorithms)
        ):
            raise ValueError(f"name the algorithms of {given.issuer}: {', '.join(sorted(ALGORITHMS))}")
        if (given.jwks is None) == (given.jwks_uri is None):
            raise ValueError(f"{given.issuer} needs either jwks or jwks_uri")
        if given.accepts not in ("access_token", "id_token"):
            raise ValueError("an issuer accepts access_token or id_token")
        if given.accepts == "access_token" and (given.clients or given.scopes):
            raise ValueError("clients and scopes are for an issuer that accepts id_token")
        read = _reader(given.issuer)
        self.given = given
        self.type = _type_name(given.type or ("JWT" if given.accepts == "id_token" else ACCESS_TOKEN))
        self._local = None if given.jwks is None else read(given.jwks)
        self._remote = None if given.jwks_uri is None else RemoteKeys(given.jwks_uri, read)

    def find(self, key_id: str) -> jwt.PyJWK | None:
        if self._remote is not None:
            return self._remote.find(key_id)
        return (self._local or {}).get(key_id)

    def client(self, payload: Mapping[str, Any], *, proof_checked: bool, nonce: str | None) -> str:
        """The client the token was given to, when it is the kind of token this issuer is named for."""
        if self.given.accepts == "id_token":
            return self._client_of_id_token(payload, nonce)
        marked = payload.get("typ") == "ID" or any(name in payload for name in ID_TOKEN_CLAIMS)
        if self.type != ACCESS_TOKEN and marked:
            raise _refuse("id_token")
        clients = [str(payload[name]) for name in CLIENT_CLAIMS if _is_text(payload.get(name))]
        if not _is_text(payload.get("sub")) or not clients:
            raise _refuse("missing_claim")
        if "cnf" in payload and not proof_checked:
            raise _refuse("sender_constrained")
        return clients[0]

    def _client_of_id_token(self, payload: Mapping[str, Any], nonce: str | None) -> str:
        audiences = payload["aud"]
        several = isinstance(audiences, list) and len(audiences) > 1
        mine = (self.given.audience, *self.given.clients)
        if payload["azp"] not in mine if "azp" in payload else several:
            raise _refuse("client")
        if "scope" in payload or "scp" in payload or payload.get("typ") == "Bearer":
            raise _refuse("access_token")
        if payload.get("nonce") != nonce:
            raise _refuse("nonce")
        if not _is_text(payload.get("sub")):
            raise _refuse("missing_claim")
        if "cnf" in payload:
            raise _refuse("sender_constrained")
        return str(payload.get("azp", self.given.audience))

    def scope(self, payload: Mapping[str, Any]) -> list[str]:
        """The scopes the token has, or for an ID token those this issuer is given."""
        if self.given.accepts == "id_token":
            scopes = self.given.scopes
            return list(scopes(payload) if callable(scopes) else scopes)
        scope = payload.get("scope", payload.get("scp"))
        if isinstance(scope, list):
            scope = " ".join(name for name in scope if isinstance(name, str))
        return scope_names(scope if isinstance(scope, str) else None)


class JwtVerifier:
    """Checks the access tokens of the providers you name, in the order docs/OAUTH.md gives."""

    def __init__(
        self, issuers: Sequence[JwtIssuer], *, clock_skew: int = 0, clock: Callable[[], int] = now
    ) -> None:
        self._issuers = {given.issuer: _Issuer(given) for given in issuers}
        if not issuers or len(self._issuers) != len(issuers):
            raise ValueError("name each issuer once")
        names = [given.name for given in issuers if given.name]
        unnamed = any(given.subject is None and not given.name for given in issuers)
        if len(set(names)) != len(names) or (len(issuers) > 1 and unnamed):
            raise ValueError(
                "with more than one issuer each needs a name of its own or subject, "
                "so that no user of one is taken for a user of another"
            )
        self._skew = clock_skew
        self._clock = clock

    def verify(
        self,
        token: str,
        *,
        proof_checked: bool = False,
        nonce: str | None = None,
        kind: Kind | None = None,
    ) -> VerifiedJwt:
        """What the JWT says.

        proof_checked: the caller checked the proof of a token tied to a
        client. nonce: the one sent with the login an ID token is from.
        kind: the kind of token this has to be, when the caller knows.
        """
        if not isinstance(token, str):
            raise _refuse("malformed")
        if len(token) > MAX_LENGTH:
            raise _refuse("too_large")
        header, payload = _unverified(token)
        iss = payload.get("iss")
        issuer = self._issuers.get(iss) if isinstance(iss, str) else None
        if issuer is None:
            raise _refuse("unknown_issuer")
        self._signed(token, header, issuer, kind)
        self._times(payload)
        audiences = payload.get("aud")
        if issuer.given.audience not in (audiences if isinstance(audiences, list) else [audiences]):
            raise _refuse("audience")
        client_id = issuer.client(payload, proof_checked=proof_checked, nonce=nonce)
        name, subject = issuer.given.name, issuer.given.subject
        own = f"{name}|{payload['sub']}" if name else payload["sub"]
        return VerifiedJwt(
            claims=payload,
            issuer=issuer.given.issuer,
            subject=subject(payload) if subject else own,
            client_id=client_id,
            scope=issuer.scope(payload),
        )

    def _signed(self, token: str, header: Mapping[str, Any], issuer: _Issuer, kind: Kind | None) -> None:
        if header.get("alg") not in issuer.given.algorithms:
            raise _refuse("algorithm")
        if _type_name(header.get("typ")) != issuer.type or kind not in (None, issuer.given.accepts):
            raise _refuse("type")
        kid = header.get("kid")
        key = issuer.find(kid) if isinstance(kid, str) else None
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
