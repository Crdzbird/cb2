"""The three ways of docs/OAUTH.md. Each stands alone."""

from __future__ import annotations

import math
import uuid
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any
from urllib.parse import parse_qsl

import jwt

from ._scope import narrow_scope, scope_names
from .access_tokens import OWN, AccessTokens, Issued, now
from .draft import Change, Draft, changed
from .errors import OAuthError
from .jwt_verifier import ALGORITHMS, JwtVerifier, Kind

GRANT = "urn:ietf:params:oauth:grant-type:token-exchange"
TYPE = "urn:ietf:params:oauth:token-type:"
KINDS: dict[str | None, Kind | None] = {
    f"{TYPE}access_token": "access_token",
    f"{TYPE}id_token": "id_token",
    f"{TYPE}jwt": None,
}


@dataclass(frozen=True, kw_only=True)
class Service:
    """A service tokens may be made for.

    scopes are those its tokens may have, all when None; lifetime is in seconds.
    """

    scopes: Collection[str] | None = None
    lifetime: int | None = None


Services = Sequence[str] | Mapping[str, Service]


class _Services:
    def __init__(self, given: Services) -> None:
        if isinstance(given, str) or not given:
            raise ValueError("name the services tokens may be made for")
        self._by_name = dict(given) if isinstance(given, Mapping) else {name: Service() for name in given}

    def get(self, name: str | None) -> Service:
        service = None if name is None else self._by_name.get(name)
        if service is None:
            raise OAuthError("invalid_target", "audience")
        return service


def _pick(claims: Mapping[str, Any], names: Sequence[str]) -> dict[str, Any]:
    return {name: claims[name] for name in names if name in claims}


def _seconds(time: str) -> int:
    return int(datetime.fromisoformat(time).timestamp())


class Exchange:
    """Way 1: swaps the JWT of a login provider for a cb2 access token of your own.

    audiences are the services tokens may be for, copy the names of claims
    to take along. change may alter a token before it is made.
    """

    def __init__(
        self,
        *,
        jwts: JwtVerifier,
        tokens: AccessTokens,
        audiences: Services,
        copy: Sequence[str] = (),
        change: Change | None = None,
    ) -> None:
        self._jwts = jwts
        self._tokens = tokens
        self._services = _Services(audiences)
        self._copy = copy
        self._change = change

    def exchange(
        self,
        token: str,
        *,
        audience: str | None,
        scope: str | None = None,
        change: Change | None = None,
        proof_checked: bool = False,
        nonce: str | None = None,
        kind: Kind | None = None,
    ) -> Issued:
        """The new token. proof_checked, nonce and kind are those of JwtVerifier.verify. Raises OAuthError."""
        service = self._services.get(audience)
        old = self._jwts.verify(token, proof_checked=proof_checked, nonce=nonce, kind=kind)
        origin = {"iss": old.issuer}
        if isinstance(old.claims.get("jti"), str):
            origin["jti"] = old.claims["jti"]
        draft = Draft(
            kind="cb2",
            audience=str(audience),
            subject=old.subject,
            client_id=old.client_id,
            scope=narrow_scope(old.scope, scope, service.scopes),
            lifetime=service.lifetime,
            claims=_pick(old.claims, self._copy),
        )
        changed(draft, old.claims, [self._change, change])
        return self._tokens.issue(
            subject=draft.subject,
            client_id=draft.client_id,
            audience=draft.audience,
            scope=" ".join(draft.scope),
            lifetime=draft.lifetime,
            not_after=old.claims["exp"],
            claims={**draft.claims, "origin": origin},
        )


def introspect(tokens: AccessTokens, token: str, *, audience: str) -> dict[str, Any]:
    """Way 2: what the login server answers to a service that asks about a token (RFC 7662).

    audience is the service that asks, which the caller has authenticated;
    a token for another one is not active to it.
    """
    try:
        claims = tokens.verify(token, audience=audience)
    except OAuthError as refusal:
        if refusal.code == "invalid_token":
            return {"active": False}
        raise
    answer = {
        "active": True,
        "token_type": "Bearer",
        **_pick(claims, ["iss", "sub", "aud", "jti", "client_id", "scope"]),
    }
    return {**answer, "exp": _seconds(claims["exp"]), "iat": _seconds(claims["iat"])}


@dataclass(frozen=True, kw_only=True)
class Signing:
    """How the JWT of way 3 is signed: your issuer, a private key pyjwt takes, its id and its algorithm."""

    issuer: str
    key: Any
    key_id: str
    algorithm: str


class HandOut:
    """Way 3: swaps a cb2 access token for a short JWT that an outside service understands.

    accepts are the audiences whose tokens may be swapped, audiences the
    outside services, copy the names of claims to take along. change may
    alter a JWT before it is made.
    """

    def __init__(
        self,
        *,
        tokens: AccessTokens,
        accepts: Sequence[str],
        signing: Signing,
        audiences: Services,
        copy: Sequence[str] = (),
        change: Change | None = None,
        lifetime: int = 300,
        clock: Callable[[], int] = now,
    ) -> None:
        if isinstance(accepts, str) or not accepts:
            raise ValueError("name the audiences whose tokens may be swapped")
        if not signing.issuer or not signing.key_id or signing.algorithm not in ALGORITHMS:
            raise ValueError("signing needs an issuer, a key_id and the algorithm of a key pair")
        self._tokens = tokens
        self._accepts = accepts
        self._signing = signing
        self._services = _Services(audiences)
        self._copy = copy
        self._change = change
        self._lifetime = lifetime
        self._clock = clock

    def exchange(
        self,
        token: str,
        *,
        audience: str | None,
        scope: str | None = None,
        change: Change | None = None,
        rules: Mapping[str, Any] | None = None,
    ) -> Issued:
        """The JWT. rules has the proof of a token tied to a client."""
        service = self._services.get(audience)
        old = self._tokens.verify(token, audience=self._accepts, rules=rules)
        draft = Draft(
            kind="jwt",
            audience=str(audience),
            subject=old["sub"],
            client_id=old["client_id"],
            scope=narrow_scope(scope_names(old.get("scope")), scope, service.scopes),
            lifetime=service.lifetime,
            claims=_pick(old, self._copy),
        )
        changed(draft, old, [self._change, change])
        taken = OWN & draft.claims.keys()
        if taken:
            raise ValueError(f"{min(taken)} is not a claim of your own")
        at = self._clock()
        lifetime = self._lifetime if draft.lifetime is None else draft.lifetime
        end = min(at + lifetime, math.floor(_seconds(old["exp"])))
        if end <= at:
            raise OAuthError("invalid_token", "expired")
        names = " ".join(draft.scope)
        claims = {
            **draft.claims,
            "iss": self._signing.issuer,
            "sub": draft.subject,
            "aud": audience,
            "exp": end,
            "iat": at,
            "jti": str(uuid.uuid4()),
            "client_id": draft.client_id,
        }
        if names:
            claims["scope"] = names
        headers = {"typ": "at+jwt", "kid": self._signing.key_id}
        made = jwt.encode(claims, self._signing.key, algorithm=self._signing.algorithm, headers=headers)
        return Issued(made, end - at, names)


@dataclass(frozen=True)
class EndpointAnswer:
    """The status and the JSON of the answer; refusal is for your log."""

    status: int
    body: dict[str, Any]
    refusal: OAuthError | None = None


def _parameters(form: str | Mapping[str, str]) -> dict[str, str]:
    pairs = list(form.items()) if isinstance(form, Mapping) else parse_qsl(form, keep_blank_values=True)
    values = dict(pairs)
    wrong = len(values) != len(pairs) or "actor_token" in values or {"audience", "resource"} <= values.keys()
    if wrong or values.get("grant_type") != GRANT or not values.get("subject_token"):
        raise OAuthError("invalid_request", "parameters")
    return values


def _swap(
    values: Mapping[str, str],
    asked: str,
    exchange: Exchange | None,
    hand_out: HandOut | None,
    nonce: str | None,
) -> Issued:
    given = values.get("subject_token_type")
    token = values["subject_token"]
    audience = values.get("audience", values.get("resource"))
    scope = values.get("scope")
    if asked == f"{TYPE}jwt" and given == f"{TYPE}access_token" and hand_out is not None:
        return hand_out.exchange(token, audience=audience, scope=scope)
    if asked == f"{TYPE}access_token" and given in KINDS and exchange is not None:
        return exchange.exchange(token, audience=audience, scope=scope, kind=KINDS[given], nonce=nonce)
    raise OAuthError("invalid_request", "token_type")


def token_endpoint(
    form: str | Mapping[str, str],
    *,
    exchange: Exchange | None = None,
    hand_out: HandOut | None = None,
    nonce: str | None = None,
) -> EndpointAnswer:
    """Ways 1 and 3 at a token endpoint (RFC 8693).

    form is the body of the request or its parameters. The caller has
    authenticated the client before. With both an exchange and a hand_out,
    requested_token_type chooses. nonce is the one of the login an ID token
    is from.
    """
    try:
        values = _parameters(form)
        asked = values.get("requested_token_type", f"{TYPE}access_token")
        made = _swap(values, asked, exchange, hand_out, nonce)
    except OAuthError as refusal:
        code = "invalid_grant" if refusal.code == "invalid_token" else refusal.code
        return EndpointAnswer(503 if code == "temporarily_unavailable" else 400, {"error": code}, refusal)
    body: dict[str, Any] = {
        "access_token": made.token,
        "issued_token_type": asked,
        "token_type": "Bearer",
        "expires_in": made.expires_in,
    }
    if made.scope:
        body["scope"] = made.scope
    return EndpointAnswer(200, body)
