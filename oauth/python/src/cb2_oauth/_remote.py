"""A key list behind an address: fetched when needed, and again for a key it does not have."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from threading import Lock
from typing import Any, Generic, TypeVar

from .errors import OAuthError

MAX_BYTES = 1_000_000
COOLDOWN = 30
FRESH = 600
TIMEOUT = 5
LOCAL = frozenset({"localhost", "127.0.0.1", "::1"})
Key = TypeVar("Key")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


_opener = urllib.request.build_opener(_NoRedirect)


def key_address(text: str) -> str:
    """The address of a key list: HTTPS, or HTTP on this computer for development."""
    url = urllib.parse.urlsplit(text)
    if url.scheme != "https" and not (url.scheme == "http" and url.hostname in LOCAL):
        raise ValueError(f"the keys of an issuer have to come over https: {url.scheme}://{url.netloc}")
    return text


def _fetch(address: str) -> Any:
    request = urllib.request.Request(address, headers={"Accept": "application/json"})  # noqa: S310
    with _opener.open(request, timeout=TIMEOUT) as answer:
        body = answer.read(MAX_BYTES + 1)
    if len(body) > MAX_BYTES:
        raise ValueError("the key list is too long")
    return json.loads(body)


class RemoteKeys(Generic[Key]):
    """Keys by their id. A made-up id makes the list be fetched at most once every 30 seconds."""

    def __init__(
        self, address: str, read: Callable[[Any], dict[str, Key]], clock: Callable[[], float] = time.monotonic
    ) -> None:
        self._address = key_address(address)
        self._read = read
        self._clock = clock
        self._known: dict[str, Key] = {}
        self._fetched = float("-inf")
        self._lock = Lock()

    def find(self, key_id: str) -> Key | None:
        """The key with this id, or None."""
        with self._lock:
            age = self._clock() - self._fetched
            if age > FRESH or (key_id not in self._known and age > COOLDOWN):
                self._refresh()
            return self._known.get(key_id)

    def _refresh(self) -> None:
        try:
            self._known = self._read(_fetch(self._address))
        except Exception as cause:
            raise OAuthError("temporarily_unavailable", "keys") from cause
        self._fetched = self._clock()
