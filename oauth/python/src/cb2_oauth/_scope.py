"""Scopes: names separated by one space."""

from __future__ import annotations

from collections.abc import Collection, Iterable

from .errors import OAuthError


def scope_names(text: str | None) -> list[str]:
    """The names in a scope text, each once."""
    return list(dict.fromkeys(name for name in (text or "").split(" ") if name))


def narrow_scope(has: Iterable[str], asked: str | None, allowed: Collection[str] | None = None) -> list[str]:
    """What the old token has, cut to what the service allows; asked names have to be among them."""
    possible = [name for name in has if allowed is None or name in allowed]
    if asked is None:
        return possible
    names = scope_names(asked)
    if any(name not in possible for name in names):
        raise OAuthError("invalid_scope", "scope")
    return names
