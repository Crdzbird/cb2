"""Everything of this package behind one object."""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any

import jwt
from cb2 import LocalKey, SecretKey
from cryptography.hazmat.primitives.serialization import load_pem_private_key

from ._scope import narrow_scope, scope_names
from .access_tokens import OWN, AccessTokens, key_list, now, remote_keys
from .draft import Change, Draft, changed
from .jwt_verifier import JwtIssuer, JwtVerifier, Kind
from .ways import (
    EndpointAnswer,
    Exchange,
    HandOut,
    Services,
    Signing,
    _Services,
    introspect,
    token_endpoint,
)

_BEARER = re.compile(r"^Bearer +", re.IGNORECASE)


@dataclass(frozen=True)
class SigningKey:
    """The key pair your JWTs are signed with, made for this alone.

    key is a PEM text or a private key of cryptography.
    """

    key: Any
    key_id: str
    algorithm: str


def _bare(token: str | None) -> str:
    """The token itself, of a token or of a whole Authorization header."""
    return _BEARER.sub("", token or "")


def _key(text: str) -> LocalKey | SecretKey:
    if text.startswith("kcb2.local."):
        return LocalKey.from_paserk(text)
    if text.startswith("kcb2.secret."):
        return SecretKey.from_paserk(text)
    raise ValueError("key is the kcb2.local or kcb2.secret text of your key")


def _private(key: Any) -> Any:
    if isinstance(key, str | bytes):
        return load_pem_private_key(key.encode() if isinstance(key, str) else key, None)
    return key


class Bridge:
    """JWTs become cb2 tokens, cb2 tokens become JWTs, and either can be changed on the way.

    issuer is your own name in the tokens. key is the kcb2 text of your key,
    or a list of them of which the first makes tokens; a service that only
    checks gives keys_at, an address, in its place. trust are the login
    providers, services what tokens may be for, partners the outside services
    that get a JWT, and signing signs it. change sees every token before it
    is made.
    """

    def __init__(
        self,
        *,
        issuer: str,
        services: Services,
        key: str | Sequence[str] | None = None,
        keys_at: str | None = None,
        trust: Sequence[JwtIssuer] = (),
        partners: Services | None = None,
        signing: SigningKey | None = None,
        change: Change | None = None,
        lifetime: int = 900,
        clock: Callable[[], int] = now,
    ) -> None:
        if (key is None) == (keys_at is None):
            raise ValueError("give either key or keys_at")
        if (partners is None) != (signing is None):
            raise ValueError("partners and signing go together")
        self._keys = [_key(text) for text in ([key] if isinstance(key, str) else key or [])]
        keys = self._keys if keys_at is None else remote_keys(keys_at)
        self._tokens = AccessTokens(issuer=issuer, keys=keys, lifetime=lifetime, clock=clock)
        self._services = _Services(services)
        self._names = list(services)
        self._change = change
        self._signing = signing
        self._exchange = None
        self._hand_out = None
        if trust:
            jwts = JwtVerifier(trust, clock=clock)
            self._exchange = Exchange(jwts=jwts, tokens=self._tokens, audiences=services, change=change)
        if partners is not None and signing is not None:
            self._hand_out = HandOut(
                tokens=self._tokens,
                accepts=self._names,
                signing=Signing(
                    issuer=issuer,
                    key=_private(signing.key),
                    key_id=signing.key_id,
                    algorithm=signing.algorithm,
                ),
                audiences=partners,
                change=change,
                clock=clock,
            )

    def from_jwt(
        self,
        token: str,
        service: str,
        *,
        scope: str | None = None,
        change: Change | None = None,
        nonce: str | None = None,
        proof_checked: bool = False,
        kind: Kind | None = None,
    ) -> str:
        """A provider's JWT becomes a cb2 token for a service."""
        if self._exchange is None:
            raise ValueError("trust names no login provider")
        return self._exchange.exchange(
            _bare(token),
            audience=service,
            scope=scope,
            change=change,
            nonce=nonce,
            proof_checked=proof_checked,
            kind=kind,
        ).token

    def to_jwt(
        self,
        token: str,
        partner: str,
        *,
        scope: str | None = None,
        change: Change | None = None,
        rules: Mapping[str, Any] | None = None,
    ) -> str:
        """A cb2 token becomes a JWT for a partner. rules has the proof of a token tied to a client."""
        if self._hand_out is None:
            raise ValueError("partners and signing are needed to hand out JWTs")
        made = self._hand_out.exchange(
            _bare(token), audience=partner, scope=scope, change=change, rules=rules
        )
        return made.token

    def change(
        self,
        token: str,
        service: str,
        change: Change | None = None,
        *,
        scope: str | None = None,
        rules: Mapping[str, Any] | None = None,
    ) -> str:
        """A cb2 token becomes another one, for the same or another service. It ends when the old one does."""
        limits = self._services.get(service)
        old = self._tokens.verify(_bare(token), audience=self._names, rules=rules)
        draft = Draft(
            kind="cb2",
            audience=service,
            subject=old["sub"],
            client_id=old["client_id"],
            scope=narrow_scope(scope_names(old.get("scope")), scope, limits.scopes),
            lifetime=limits.lifetime,
            claims={name: value for name, value in old.items() if name not in OWN and name != "origin"},
        )
        changed(draft, old, [self._change, change])
        kept = {"origin": old["origin"]} if "origin" in old else {}
        return self._make(
            draft, kept, not_after=datetime.fromisoformat(old["exp"]).timestamp(), cnf=old.get("cnf")
        )

    def issue(
        self,
        user: str,
        service: str,
        *,
        scope: str = "",
        client_id: str = "own",
        lifetime: int | None = None,
        cnf: str | None = None,
        claims: Mapping[str, Any] | None = None,
    ) -> str:
        """A new cb2 token for a user you signed in yourself."""
        limits = self._services.get(service)
        draft = Draft(
            kind="cb2",
            audience=service,
            subject=user,
            client_id=client_id,
            scope=narrow_scope(scope_names(scope), scope, limits.scopes),
            lifetime=limits.lifetime if lifetime is None else lifetime,
            claims=dict(claims or {}),
        )
        return self._make(changed(draft, {}, [self._change]), {}, cnf=cnf)

    def _make(self, draft: Draft, kept: dict[str, Any], **limits: Any) -> str:
        return self._tokens.issue(
            subject=draft.subject,
            client_id=draft.client_id,
            audience=draft.audience,
            scope=" ".join(draft.scope),
            lifetime=draft.lifetime,
            claims={**draft.claims, **kept},
            **limits,
        ).token

    def open(
        self,
        token: str | None,
        service: str,
        *,
        scope: str | None = None,
        rules: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """The claims of a cb2 token, or of an Authorization header with one, for the service that asks."""
        return self._tokens.verify(_bare(token), audience=service, scope=scope, rules=rules)

    def introspect(self, token: str, service: str) -> dict[str, Any]:
        """What to tell a service that asks whether a token is good (RFC 7662)."""
        return introspect(self._tokens, _bare(token), audience=service)

    def answer(self, form: str | Mapping[str, str], *, nonce: str | None = None) -> EndpointAnswer:
        """Answers a request to a token endpoint (RFC 8693) in both directions."""
        return token_endpoint(form, exchange=self._exchange, hand_out=self._hand_out, nonce=nonce)

    def jwks(self) -> dict[str, Any]:
        """The public half of your signing key as a JSON Web Key Set, for your partners."""
        if self._signing is None:
            raise ValueError("partners and signing are needed to hand out JWTs")
        algorithm = jwt.get_algorithm_by_name(self._signing.algorithm)
        public: Any = algorithm.to_jwk(_private(self._signing.key).public_key())
        entry = json.loads(public)
        entry.pop("key_ops", None)
        about = {"kid": self._signing.key_id, "alg": self._signing.algorithm, "use": "sig"}
        return {"keys": [{**entry, **about}]}

    def public_keys(self) -> dict[str, Any]:
        """Your public cb2 keys, for services that check cb2.public tokens with keys_at."""
        return key_list([key for key in self._keys if isinstance(key, SecretKey)])
