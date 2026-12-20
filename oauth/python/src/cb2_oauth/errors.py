"""The refusal of every function here."""

from __future__ import annotations


class OAuthError(Exception):
    """A refusal.

    code is the OAuth error to answer with (invalid_token, invalid_scope,
    invalid_target, invalid_request, insufficient_scope or
    temporarily_unavailable); reason says which check failed, for the log
    and not for the client.
    """

    def __init__(self, code: str, reason: str) -> None:
        super().__init__(f"{code}: {reason}")
        self.code = code
        self.reason = reason

    @property
    def status(self) -> int:
        """The HTTP status that goes with the code when a service refuses a request."""
        return {"invalid_token": 401, "insufficient_scope": 403, "temporarily_unavailable": 503}.get(
            self.code, 400
        )
