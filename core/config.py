"""Configuration loading and fail-fast validation for the OIDC client (v2)."""

from __future__ import annotations

import json
import os
from typing import Any
from urllib.parse import urlparse

from .constants import (
    DEFAULT_AUTHORIZE_ENDPOINT,
    DEFAULT_JWKS_URI,
    DEFAULT_PENDING_TTL_SECONDS,
    DEFAULT_PROFILE_API,
    DEFAULT_REFRESH_CACHE_SECONDS,
    DEFAULT_REFRESH_LEEWAY_SECONDS,
    DEFAULT_SCOPE,
    DEFAULT_TIMEOUT_SECONDS,
    DEFAULT_TOKEN_ENDPOINT,
    LEGACY_CLIENT_CONFIG_KEYS,
    LEGACY_SERVER_CONFIG_KEYS,
    MFA_ACR,
)
from .exceptions import OAuthConfigError, OAuthConfigMissingError, OAuthResultError
from .validation import validate_oauth_config

_TOP_LEVEL_KEYS = frozenset(
    {"enabled", "resolve_real_ip", "whitelist", "server", "client"}
)
_SERVER_KEYS = frozenset(
    {
        "url",
        "issuer",
        "authorize_endpoint",
        "token_endpoint",
        "profile_api",
        "jwks_uri",
        "timeout_seconds",
    }
)
_CLIENT_KEYS = frozenset(
    {
        "id",
        "secret",
        "url",
        "callback_path",
        "scope",
        "pkce",
        "require_mfa",
        "acr_values",
        "refresh_leeway_seconds",
        "refresh_cache_seconds",
        "pending_ttl_seconds",
    }
)


def _as_mapping(value: Any, name: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise OAuthConfigError("config section %r must be a JSON object" % name)
    return value


def _as_bool(value: Any, name: str, default: bool) -> bool:
    if value is None:
        return default
    if not isinstance(value, bool):
        raise OAuthConfigError("config %r must be a boolean" % name)
    return value


def _as_number(value: Any, name: str, default: float, *, minimum: float,
               exclusive_minimum: bool = False) -> float:
    if value is None:
        return float(default)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise OAuthConfigError("config %r must be a number" % name)
    number = float(value)
    if exclusive_minimum:
        if number <= minimum:
            raise OAuthConfigError("config %r must be greater than %s" % (name, minimum))
    elif number < minimum:
        raise OAuthConfigError("config %r must be at least %s" % (name, minimum))
    return number


def _base_url(value: Any, name: str) -> str:
    """Validate an http(s) base URL and normalize away a trailing slash."""
    if not isinstance(value, str) or not value.strip():
        raise OAuthConfigError("config %r is required and must be a URL" % name)
    raw = value.strip()
    parsed = urlparse(raw)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        raise OAuthConfigError(
            "config %r must be an absolute http:// or https:// URL" % name
        )
    if parsed.query or parsed.fragment or parsed.params:
        raise OAuthConfigError(
            "config %r must not contain a query string or fragment" % name
        )
    return raw.rstrip("/")


def _path(value: Any, name: str, default: str | None = None) -> str:
    if value is None:
        if default is None:
            raise OAuthConfigError("config %r is required" % name)
        return default
    if not isinstance(value, str) or not value.strip():
        raise OAuthConfigError("config %r must be a non-empty path" % name)
    raw = value.strip()
    if not raw.startswith("/") or raw.startswith("//"):
        raise OAuthConfigError("config %r must be an absolute path beginning with a single '/'" % name)
    if any(ch in raw for ch in ("?", "#", " ", "\\")) or any(ord(ch) < 0x20 for ch in raw):
        raise OAuthConfigError("config %r must be a plain path" % name)
    return raw


def _client_id(value: Any) -> int:
    if isinstance(value, bool):
        raise OAuthConfigError("config 'client.id' must be a positive integer")
    if isinstance(value, str) and value.strip().isdigit():
        value = int(value.strip())
    if not isinstance(value, int) or value <= 0:
        raise OAuthConfigError("config 'client.id' must be a positive integer")
    return value


def _scope(value: Any) -> str:
    if value is None:
        return DEFAULT_SCOPE
    if not isinstance(value, str) or not value.strip():
        raise OAuthConfigError("config 'client.scope' must be a non-empty string")
    tokens = value.split()
    if "openid" not in tokens:
        raise OAuthConfigError("config 'client.scope' must include 'openid'")
    return " ".join(tokens)


def _acr_values(value: Any, require_mfa: bool) -> list[str]:
    if value is None:
        items: list[str] = []
    elif isinstance(value, str):
        items = value.split()
    elif isinstance(value, (list, tuple)):
        items = []
        for item in value:
            if not isinstance(item, str) or not item.strip():
                raise OAuthConfigError("config 'client.acr_values' entries must be non-empty strings")
            if any(ch.isspace() for ch in item.strip()):
                raise OAuthConfigError("config 'client.acr_values' entries must not contain spaces")
            items.append(item.strip())
    else:
        raise OAuthConfigError("config 'client.acr_values' must be a string or a list of strings")
    deduped: list[str] = []
    for item in items:
        if item not in deduped:
            deduped.append(item)
    if require_mfa and MFA_ACR not in deduped:
        deduped.append(MFA_ACR)
    return deduped


def _reject_legacy(section: dict[str, Any], legacy_keys: frozenset[str],
                   section_name: str) -> None:
    found = sorted(legacy_keys.intersection(section.keys()))
    if found:
        raise OAuthConfigError(
            "legacy auth_connect v1 config key(s) in %r are not supported: %s. "
            "v2 uses the OIDC endpoints (/oidc/authorize, /oidc/token, "
            "/api/account/me) and has no bearer admin API; see README "
            "'Migrating from v1'." % (section_name, ", ".join(found))
        )


def _reject_unknown(section: dict[str, Any], allowed: frozenset[str],
                    section_name: str) -> None:
    unknown = sorted(set(section.keys()) - allowed)
    if unknown:
        raise OAuthConfigError(
            "unknown config key(s) in %r: %s" % (section_name, ", ".join(unknown))
        )


def normalize_oauth_config(raw: Any) -> dict[str, Any]:
    """Validate and fill defaults for a raw config mapping.

    Raises ``OAuthConfigError`` for missing secrets/credentials, unsafe URLs,
    retired v1 keys, or malformed values. Never includes the client secret in
    an error message.

    A disabled configuration may be minimal (``{"enabled": false}``): neither
    ``server`` nor ``client`` is then required, because no OAuth flow, verifier
    or network call will be constructed. If either section is supplied in a
    disabled config, both are still fully validated (so retired v1 keys and
    malformed values keep failing fast instead of silently rotting).
    """
    if not isinstance(raw, dict):
        raise OAuthConfigError("OAuth config must be a JSON object")

    _reject_unknown(raw, _TOP_LEVEL_KEYS, "root")

    enabled = _as_bool(raw.get("enabled"), "enabled", True)
    resolve_real_ip = _as_bool(raw.get("resolve_real_ip"), "resolve_real_ip", False)
    whitelist_raw = raw.get("whitelist")
    if whitelist_raw is None:
        whitelist: list[str] = []
    elif isinstance(whitelist_raw, list) and all(isinstance(x, str) for x in whitelist_raw):
        whitelist = list(whitelist_raw)
    else:
        raise OAuthConfigError("config 'whitelist' must be a list of strings")

    raw_server_present = raw.get("server") is not None
    raw_client_present = raw.get("client") is not None
    if not enabled:
        if not raw_server_present and not raw_client_present:
            return _validated_config({
                "enabled": False,
                "resolve_real_ip": resolve_real_ip,
                "whitelist": whitelist,
                "server": None,
                "client": None,
            })
        if raw_server_present != raw_client_present:
            raise OAuthConfigError(
                "disabled OAuth config must omit both 'server' and 'client', "
                "or provide both"
            )

    raw_server = _as_mapping(raw.get("server"), "server")
    raw_client = _as_mapping(raw.get("client"), "client")
    _reject_legacy(raw_server, LEGACY_SERVER_CONFIG_KEYS, "server")
    _reject_legacy(raw_client, LEGACY_CLIENT_CONFIG_KEYS, "client")
    _reject_unknown(raw_server, _SERVER_KEYS, "server")
    _reject_unknown(raw_client, _CLIENT_KEYS, "client")

    server_url = _base_url(raw_server.get("url"), "server.url")
    issuer = (
        _base_url(raw_server["issuer"], "server.issuer")
        if raw_server.get("issuer") not in (None, "")
        else server_url
    )

    server = {
        "url": server_url,
        "issuer": issuer,
        "authorize_endpoint": _path(raw_server.get("authorize_endpoint"),
                                    "server.authorize_endpoint", DEFAULT_AUTHORIZE_ENDPOINT),
        "token_endpoint": _path(raw_server.get("token_endpoint"),
                                "server.token_endpoint", DEFAULT_TOKEN_ENDPOINT),
        "profile_api": _path(raw_server.get("profile_api"),
                             "server.profile_api", DEFAULT_PROFILE_API),
        "jwks_uri": _path(raw_server.get("jwks_uri"),
                          "server.jwks_uri", DEFAULT_JWKS_URI),
        "timeout_seconds": _as_number(raw_server.get("timeout_seconds"),
                                      "server.timeout_seconds", DEFAULT_TIMEOUT_SECONDS,
                                      minimum=0, exclusive_minimum=True),
    }

    client_url = _base_url(raw_client.get("url"), "client.url")
    client_id = _client_id(raw_client.get("id"))
    secret = raw_client.get("secret")
    if not isinstance(secret, str) or not secret:
        raise OAuthConfigError(
            "config 'client.secret' is required and must be a non-empty string"
        )
    callback_path = _path(raw_client.get("callback_path"), "client.callback_path")
    scope = _scope(raw_client.get("scope"))
    pkce = _as_bool(raw_client.get("pkce"), "client.pkce", True)
    require_mfa = _as_bool(raw_client.get("require_mfa"), "client.require_mfa", False)
    acr_values = _acr_values(raw_client.get("acr_values"), require_mfa)
    refresh_leeway = _as_number(raw_client.get("refresh_leeway_seconds"),
                                "client.refresh_leeway_seconds",
                                DEFAULT_REFRESH_LEEWAY_SECONDS, minimum=0)
    refresh_cache = _as_number(raw_client.get("refresh_cache_seconds"),
                               "client.refresh_cache_seconds",
                               DEFAULT_REFRESH_CACHE_SECONDS, minimum=0)
    pending_ttl = _as_number(raw_client.get("pending_ttl_seconds"),
                             "client.pending_ttl_seconds",
                             DEFAULT_PENDING_TTL_SECONDS, minimum=0,
                             exclusive_minimum=True)

    normalized = {
        "enabled": enabled,
        "resolve_real_ip": resolve_real_ip,
        "whitelist": whitelist,
        "server": server,
        "client": {
            "id": client_id,
            "secret": secret,
            "url": client_url,
            "callback_path": callback_path,
            "scope": scope,
            "pkce": pkce,
            "require_mfa": require_mfa,
            "acr_values": acr_values,
            "refresh_leeway_seconds": refresh_leeway,
            "refresh_cache_seconds": refresh_cache,
            "pending_ttl_seconds": pending_ttl,
        },
    }

    return _validated_config(normalized)


def _validated_config(normalized: dict[str, Any]) -> dict[str, Any]:
    try:
        return validate_oauth_config(normalized)
    except OAuthResultError as exc:
        raise OAuthConfigError("invalid OAuth config: %s" % exc.msg) from exc


def load_oauth_config(config_file: str | os.PathLike[str]) -> dict[str, Any]:
    """Load, validate and normalize an OAuth config file (fail fast)."""
    try:
        with open(config_file, encoding="utf-8") as file_obj:
            raw = json.load(file_obj)
    except FileNotFoundError as exc:
        raise OAuthConfigMissingError(
            "OAuth config file not found: %s" % config_file
        ) from exc
    except OSError as exc:
        raise OAuthConfigError("cannot read OAuth config file: %s" % config_file) from exc
    except ValueError as exc:
        raise OAuthConfigError("OAuth config file is not valid JSON") from exc
    return normalize_oauth_config(raw)
