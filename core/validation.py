"""Validation and serialization helpers with optional Pydantic support."""

from __future__ import annotations

from typing import Any

from .exceptions import OAuthResultError
from .schemas import (
    HAS_PYDANTIC,
    ErrorPayload,
    OAuthConfigPayload,
    RefreshTokenRequest,
    TokenExchangeRequest,
    TokenResponse,
    UserPayload,
)


def is_pydantic_enabled() -> bool:
    """Return True when the optional Pydantic dependency is available."""
    return HAS_PYDANTIC


def _model_validate(schema: Any, payload: Any) -> Any:
    if not HAS_PYDANTIC or schema is None:
        return payload
    try:
        return schema.model_validate(payload)
    except Exception as exc:
        raise OAuthResultError("invalid data format", detail=str(exc)) from exc


def validate_oauth_config(config: dict[str, Any]) -> dict[str, Any]:
    """Validate an already-normalized OAuth config payload when Pydantic is present."""
    if not HAS_PYDANTIC:
        return config
    model = _model_validate(OAuthConfigPayload, config)
    return model.model_dump(exclude_none=False)


def validate_token_request(payload: dict[str, Any]) -> dict[str, Any]:
    """Validate the outbound authorization-code token request body."""
    if not HAS_PYDANTIC:
        return payload
    model = _model_validate(TokenExchangeRequest, payload)
    return model.model_dump(exclude_none=True)


def validate_refresh_request(payload: dict[str, Any]) -> dict[str, Any]:
    """Validate the outbound refresh-token request body."""
    if not HAS_PYDANTIC:
        return payload
    model = _model_validate(RefreshTokenRequest, payload)
    return model.model_dump(exclude_none=True)


def validate_token_response(payload: Any) -> dict[str, Any]:
    """Validate an inbound token response payload."""
    if not HAS_PYDANTIC:
        return payload
    model = _model_validate(TokenResponse, payload)
    return model.model_dump(exclude_none=False)


def validate_user_payload(payload: Any) -> dict[str, Any]:
    """Validate a user payload from the account API."""
    if not HAS_PYDANTIC:
        return payload
    model = _model_validate(UserPayload, payload)
    return model.model_dump(exclude_none=False)


def serialize_error_payload(msg: str, detail: Any = None,
                            code: str | None = None,
                            redirect_url: str | None = None,
                            retry_after: str | None = None) -> dict[str, Any]:
    """Serialize an API error payload for Flask-bound JSON responses."""
    payload: dict[str, Any] = {"msg": msg, "detail": detail}
    if code is not None:
        payload["code"] = code
    if retry_after is not None:
        payload["retry_after"] = retry_after
    if redirect_url is not None:
        payload["redirect_url"] = redirect_url
    if not HAS_PYDANTIC:
        return payload
    model = _model_validate(ErrorPayload, payload)
    return model.model_dump(exclude_none=True)
