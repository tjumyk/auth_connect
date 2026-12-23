"""Parsers for auth server responses into domain objects (v2)."""

from __future__ import annotations

import re
from typing import Any

from .exceptions import OAuthAPIError, OAuthRequestError, OAuthResultError, OAuthTokenError
from .models import Group, User
from .validation import validate_token_response, validate_user_payload


def _as_int(value: Any, *, field: str) -> int:
    if isinstance(value, bool):
        raise OAuthResultError("%s should be an integer" % field)
    if isinstance(value, int):
        return value
    raise OAuthResultError("%s should be an integer" % field)


def _json_object(response: Any) -> dict[str, Any]:
    try:
        data = response.json()
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


_RETRY_AFTER_RE = re.compile(r"^[0-9A-Za-z ,:+-]{1,64}$")


def _retry_after(response: Any) -> str | None:
    """Return a validated ``Retry-After`` header, or None.

    Restricted to delay-seconds/HTTP-date characters and bounded length so a
    hostile upstream value cannot become a header-injection vector when the
    SDK propagates it to its own caller.
    """
    headers = getattr(response, "headers", None)
    if headers is None:
        return None
    try:
        value = headers.get("Retry-After")
    except AttributeError:
        return None
    if isinstance(value, bytes):
        value = value.decode("ascii", "ignore")
    if not isinstance(value, str):
        return None
    value = value.strip()
    if not value or not _RETRY_AFTER_RE.fullmatch(value):
        return None
    return value


def parse_response_error(response: Any) -> OAuthRequestError | OAuthAPIError:
    """Map a failed account-API response to a typed exception.

    The account API uses ``{"msg", "detail"}`` (optionally ``code``); accept
    ``{"error", "error_description"}`` too so a proxy/upstream answer is mapped
    consistently instead of being reduced to a bare status code.
    """
    status = int(getattr(response, "status_code", 0))
    data = _json_object(response)
    msg = data.get("msg") if isinstance(data.get("msg"), str) and data.get("msg") else None
    detail = data.get("detail")
    code = data.get("code") if isinstance(data.get("code"), str) and data.get("code") else None
    if msg is None and isinstance(data.get("error"), str) and data.get("error"):
        code = code or data["error"]
        description = data.get("error_description")
        msg = description if isinstance(description, str) and description else code
        detail = code
    retry_after = _retry_after(response)
    if 400 <= status < 500:
        return OAuthRequestError(
            msg=msg or ("request rejected (status %d)" % status),
            detail=detail,
            code=code,
            status=status,
            retry_after=retry_after,
        )
    return OAuthAPIError(
        msg="OIDC/account API failed (status %d)" % status,
        detail=detail,
        code=code,
        status=status,
        retry_after=retry_after,
    )


def parse_token_error(response: Any) -> OAuthTokenError | OAuthAPIError:
    """Map a failed token-endpoint response to a typed exception.

    Deliberately does not echo the raw response body: a malformed proxy error
    page could reflect request data. Only the RFC 6749 error code/description
    are kept.
    """
    status = int(getattr(response, "status_code", 0))
    data = _json_object(response)
    code = data.get("error") if isinstance(data.get("error"), str) and data.get("error") else None
    description = data.get("error_description") if isinstance(data.get("error_description"), str) else None
    if code is None and isinstance(data.get("msg"), str) and data.get("msg"):
        code = data["msg"]
    if description is None and isinstance(data.get("detail"), str):
        description = data["detail"]
    retry_after = _retry_after(response)
    if 400 <= status < 500:
        return OAuthTokenError(
            msg=description or code or "token request rejected",
            detail=code,
            code=code,
            status=status,
            retry_after=retry_after,
        )
    return OAuthAPIError(
        msg="OIDC token endpoint failed (status %d)" % status,
        detail=code,
        code=code,
        status=status,
        retry_after=retry_after,
    )


def parse_token_response(payload: Any) -> dict[str, Any]:
    """Validate and normalize an OIDC token response."""
    data = validate_token_response(payload)
    if not isinstance(data, dict):
        raise OAuthResultError("token response must be a JSON object")

    access_token = data.get("access_token")
    if not isinstance(access_token, str) or not access_token:
        raise OAuthResultError("access_token is missing or empty")

    token_type = data.get("token_type", "Bearer")
    if token_type is None:
        token_type = "Bearer"
    if not isinstance(token_type, str) or token_type.lower() != "bearer":
        raise OAuthResultError("token_type must be Bearer")

    expires_in_raw = data.get("expires_in")
    expires_in: int | None
    if expires_in_raw is None:
        expires_in = None
    elif isinstance(expires_in_raw, bool) or not isinstance(expires_in_raw, (int, float)):
        raise OAuthResultError("expires_in must be a positive integer")
    elif isinstance(expires_in_raw, float):
        if not expires_in_raw.is_integer() or expires_in_raw < 1:
            raise OAuthResultError("expires_in must be a positive integer")
        expires_in = int(expires_in_raw)
    else:
        if expires_in_raw < 1:
            raise OAuthResultError("expires_in must be a positive integer")
        expires_in = expires_in_raw

    refresh_token = data.get("refresh_token")
    if refresh_token is not None and (not isinstance(refresh_token, str) or not refresh_token):
        raise OAuthResultError("refresh_token must be a non-empty string when present")

    id_token = data.get("id_token")
    if id_token is not None and (not isinstance(id_token, str) or not id_token):
        raise OAuthResultError("id_token must be a non-empty string when present")

    scope = data.get("scope")
    if scope is None:
        scope = ""
    elif not isinstance(scope, str):
        raise OAuthResultError("scope must be a string")

    return {
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": expires_in,
        "refresh_token": refresh_token,
        "id_token": id_token,
        "scope": scope,
    }


def parse_group(group_dict: Any) -> Group:
    """Parse and validate a group payload into a :class:`Group`."""
    if not isinstance(group_dict, dict) or not group_dict:
        raise OAuthResultError("empty group body")
    group_id = _as_int(group_dict.get("id"), field="group id")
    name = group_dict.get("name")
    if not isinstance(name, str) or not name:
        raise OAuthResultError("group name is missing or empty")
    description = group_dict.get("description")
    if description is not None and not isinstance(description, str):
        raise OAuthResultError("group description must be a string")
    return Group(group_id, name, description)


def parse_user(user_dict: Any, server_url: str) -> User:
    """Parse and validate a user payload from ``/api/account/me``."""
    normalized = validate_user_payload(user_dict)
    if not isinstance(normalized, dict) or not normalized:
        raise OAuthResultError("empty user body")

    user_id = _as_int(normalized.get("id"), field="user id")
    name = normalized.get("name")
    if not isinstance(name, str) or not name:
        raise OAuthResultError("user name is missing or empty")
    email = normalized.get("email")
    if not isinstance(email, str) or not email:
        raise OAuthResultError("user email is missing or empty")
    nickname = normalized.get("nickname")
    if nickname is not None and not isinstance(nickname, str):
        raise OAuthResultError("user nickname must be a string")
    avatar = normalized.get("avatar")
    if avatar is not None and not isinstance(avatar, str):
        raise OAuthResultError("user avatar must be a string")
    if avatar and not avatar.startswith("http://") and not avatar.startswith("https://"):
        avatar = server_url + "/" + avatar.lstrip("/")

    user = User(user_id, name, email, nickname, avatar)
    group_dicts = normalized.get("groups")
    if group_dicts is None:
        group_dicts = []
    if not isinstance(group_dicts, list):
        raise OAuthResultError("user groups must be a list")
    for group_dict in group_dicts:
        user.groups.append(parse_group(group_dict))
    return user
