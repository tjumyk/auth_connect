"""HTTP client for the OIDC token endpoint and the account profile API (v2).

DS-02: ``client_secret`` (and all token-endpoint parameters) travel in the POST
form body, never in the query string.
DS-03: the access token travels only in ``Authorization: Bearer``. No resource
call puts a token in the URL.
"""

from __future__ import annotations

from typing import Any

import requests

from .exceptions import OAuthAPIError, OAuthRequestError, OAuthResultError
from .models import User
from .parsers import (
    parse_response_error,
    parse_token_error,
    parse_token_response,
    parse_user,
)
from .validation import (
    validate_refresh_request,
    validate_token_request,
)


def _server_url(config: dict[str, Any], path: str) -> str:
    return config["server"]["url"] + path


def _timeout(config: dict[str, Any]) -> float:
    return float(config["server"]["timeout_seconds"])


def _post_token(config: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
    """POST a form body to the token endpoint; never place credentials in the URL."""
    url = _server_url(config, config["server"]["token_endpoint"])
    try:
        response = requests.post(
            url,
            data=payload,
            headers={"Accept": "application/json"},
            timeout=_timeout(config),
            allow_redirects=False,
        )
    except requests.RequestException as exc:
        raise OAuthAPIError("failed to access OIDC token endpoint") from exc
    if response.status_code != 200:
        raise parse_token_error(response)
    try:
        data = response.json()
    except ValueError as exc:
        raise OAuthResultError("token response is not JSON") from exc
    return parse_token_response(data)


def request_access_token(config: dict[str, Any], code: str,
                         redirect_uri: str,
                         code_verifier: str | None = None) -> dict[str, Any]:
    """Exchange an authorization code for tokens (``grant_type=authorization_code``)."""
    if not isinstance(code, str) or not code:
        raise OAuthRequestError("authorization code is required", status=400)
    if not isinstance(redirect_uri, str) or not redirect_uri:
        raise OAuthRequestError("redirect_uri is required", status=400)
    client_config = config["client"]
    payload: dict[str, Any] = {
        "grant_type": "authorization_code",
        "client_id": client_config["id"],
        "client_secret": client_config["secret"],
        "redirect_uri": redirect_uri,
        "code": code,
    }
    if code_verifier:
        payload["code_verifier"] = code_verifier
    payload = validate_token_request(payload)
    return _post_token(config, payload)


def request_refresh_token(config: dict[str, Any], refresh_token: str) -> dict[str, Any]:
    """Rotate a refresh token (``grant_type=refresh_token``)."""
    if not isinstance(refresh_token, str) or not refresh_token:
        raise OAuthRequestError("refresh token is required", status=400)
    client_config = config["client"]
    payload: dict[str, Any] = {
        "grant_type": "refresh_token",
        "client_id": client_config["id"],
        "client_secret": client_config["secret"],
        "refresh_token": refresh_token,
    }
    payload = validate_refresh_request(payload)
    return _post_token(config, payload)


def request_oauth_user(config: dict[str, Any], access_token: str) -> User:
    """Fetch the current user (with groups) from ``/api/account/me`` using Bearer."""
    if not isinstance(access_token, str) or not access_token:
        raise OAuthRequestError("access token is required", status=401, code="invalid_token")
    url = _server_url(config, config["server"]["profile_api"])
    headers = {
        "Authorization": "Bearer " + access_token,
        "Accept": "application/json",
    }
    try:
        response = requests.get(
            url,
            headers=headers,
            timeout=_timeout(config),
            allow_redirects=False,
        )
    except requests.RequestException as exc:
        raise OAuthAPIError("failed to access account API") from exc
    if response.status_code != 200:
        raise parse_response_error(response)
    try:
        data = response.json()
    except ValueError as exc:
        raise OAuthResultError("account API response is not JSON") from exc
    return parse_user(data, config["server"]["url"])
