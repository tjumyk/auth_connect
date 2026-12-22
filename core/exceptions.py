"""Domain exceptions used by the OIDC client library (v2)."""

from __future__ import annotations

from typing import Any


class OAuthError(Exception):
    """Base class for all auth_connect errors.

    ``code`` carries a machine-readable RFC 6749/OIDC error code where one
    exists (``invalid_grant``, ``unmet_authentication_requirements``, ...).
    ``status`` is an optional HTTP status suggestion for rendering.
    """

    def __init__(self, msg: str, detail: Any = None, code: str | None = None,
                 status: int | None = None):
        self.msg = msg
        self.detail = detail
        self.code = code
        self.status = status
        super().__init__(msg)


class OAuthRequired(OAuthError):
    """Raised when an authenticated session is required but missing."""

    def __init__(self) -> None:
        super().__init__("authentication required")


class OAuthRequestError(OAuthError):
    """Raised when the remote server rejects a request (4xx)."""


class OAuthAPIError(OAuthError):
    """Raised when the server fails, is unreachable, or returns a 5xx."""


class OAuthResultError(OAuthError):
    """Raised when a server response payload is malformed or fails validation."""


class OAuthConfigError(OAuthError):
    """Raised when the client configuration is missing or unsafe (fail fast)."""


class OAuthStateError(OAuthRequestError):
    """Raised when a login callback has a missing, mismatched or expired state."""

    def __init__(self, msg: str = "invalid login state",
                 detail: Any = None) -> None:
        super().__init__(msg, detail=detail, code="invalid_state", status=400)


class OAuthTokenError(OAuthRequestError):
    """Raised when the token endpoint answers with an RFC 6749 error."""


__all__ = [
    "OAuthError",
    "OAuthRequired",
    "OAuthRequestError",
    "OAuthAPIError",
    "OAuthResultError",
    "OAuthConfigError",
    "OAuthStateError",
    "OAuthTokenError",
]
