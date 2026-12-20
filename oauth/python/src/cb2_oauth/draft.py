"""Changing a token before it is made."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from copy import deepcopy
from dataclasses import dataclass, field
from typing import Any, Literal

from ._scope import scope_names


@dataclass
class Draft:
    """A token before it is made. A change alters it in place.

    What it cannot alter is who makes the token, for whom it is, and that it
    ends with the old one. lifetime is in seconds, None for the usual, and
    claims are those of your own.
    """

    kind: Literal["cb2", "jwt"]
    audience: str
    subject: str
    client_id: str
    scope: list[str]
    lifetime: int | None = None
    claims: dict[str, Any] = field(default_factory=dict)


Change = Callable[[Draft, Mapping[str, Any]], None]
"""Gets the draft and the claims of the old token, which are empty for a new one. Raise to refuse."""


def changed(draft: Draft, claims: Mapping[str, Any], changes: Sequence[Change | None]) -> Draft:
    """The draft after every change, with its audience as it was."""
    audience = draft.audience
    for change in changes:
        if change is not None:
            change(draft, deepcopy(dict(claims)))
    if not draft.subject or not isinstance(draft.subject, str):
        raise ValueError("a token needs a subject")
    draft.audience = audience
    draft.scope = scope_names(" ".join(draft.scope))
    return draft
