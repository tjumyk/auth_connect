"""Flask integration for auth_connect v2 (OIDC authorization code flow).

Security properties implemented here:
- DS-01: a random ``state`` (and ``nonce``) is stored in the session before the
  redirect and compared with ``secrets.compare_digest`` on callback, then
  consumed once. Missing/mismatched/expired state is rejected without a token
  exchange.
- DS-02 / DS-03: see ``core/client.py``.
- DS-04: access tokens are refreshed through a process-local single-flight
  coordinator; ``invalid_grant`` clears local tokens and sends the user back
  through login (Q2/N3-A).
- O3-A: profile and admin decisions come from ``/api/account/me`` over Bearer
  (which includes groups). No bearer admin API helper is provided.
- D2-2: ``require_mfa`` (default off) sends ``acr_values`` and fails closed
  unless the verified ID token proves MFA; ``acr``/``amr`` are parsed and
  exposed on the user and through ``get_acr``/``get_amr``.
- PKCE is optional and, when enabled, only S256 is used.
"""

from __future__ import annotations

import html
import secrets
import time
from dataclasses import dataclass
from functools import wraps
from typing import Any, Callable
from urllib.parse import urlencode, urlparse

from flask import (
    Flask,
    current_app,
    g,
    has_request_context,
    jsonify,
    redirect,
    request,
    session,
)

from . import client
from .config import load_oauth_config
from .constants import (
    CONFIG_KEY,
    DEFAULT_ACCESS_TTL_SECONDS,
    REQUEST_USER_KEY,
    RUNTIME_EXTENSION_KEY,
    SESSION_ACCESS_TOKEN_KEY,
    SESSION_ACR_KEY,
    SESSION_AMR_KEY,
    SESSION_PENDING_KEY,
    SESSION_REFRESH_TOKEN_KEY,
    SESSION_TOKEN_EXPIRES_AT_KEY,
    SESSION_TOKEN_SCOPE_KEY,
    SESSION_UID_KEY,
)
from .exceptions import (
    OAuthAPIError,
    OAuthConfigError,
    OAuthError,
    OAuthRequestError,
    OAuthRequired,
    OAuthResultError,
    OAuthStateError,
    OAuthTokenError,
)
from .models import Group, User
from .oidc import IdTokenVerifier, generate_pkce_pair, mfa_satisfied
from .refresh import RefreshCoordinator, TokenSet
from .validation import serialize_error_payload

SessionTokenKeys = (
    SESSION_UID_KEY,
    SESSION_ACCESS_TOKEN_KEY,
    SESSION_REFRESH_TOKEN_KEY,
    SESSION_TOKEN_EXPIRES_AT_KEY,
    SESSION_TOKEN_SCOPE_KEY,
    SESSION_ACR_KEY,
    SESSION_AMR_KEY,
)


@dataclass
class _Runtime:
    """Per-Flask-app runtime state (config, verifier, single-flight refreshes)."""

    config: dict[str, Any]
    login_callback: Callable[[User], Any] | None
    verifier: IdTokenVerifier
    refresh: RefreshCoordinator


def _get_runtime() -> _Runtime:
    runtime = current_app.extensions.get(RUNTIME_EXTENSION_KEY)
    if runtime is None:
        raise OAuthRequestError("oauth app is not initialized")
    return runtime


def _current_runtime_or_none() -> _Runtime | None:
    if not has_request_context():
        return None
    return current_app.extensions.get(RUNTIME_EXTENSION_KEY)


def _error_html(msg: Any, detail: Any = None) -> str:
    """Escape error text: exceptions can carry server-supplied strings (AUTH-059)."""
    escaped_msg = html.escape(str(msg))
    escaped_detail = html.escape("" if detail is None else str(detail))
    return "<html><body><h1>%s</h1><p>%s</p></body></html>" % (escaped_msg, escaped_detail)


def _preferred_mime() -> str:
    mimes = request.accept_mimetypes
    for mime in mimes:
        if mime[0] == "text/html":
            return mime[0]
        if mime[0] == "application/json":
            return mime[0]
    return "text/html"


def _is_oauth_skipped(runtime: _Runtime) -> bool:
    config = runtime.config
    if not config.get("enabled"):
        return True
    whitelist = config.get("whitelist")
    if whitelist:
        if config.get("resolve_real_ip"):
            ip = request.environ.get("HTTP_X_REAL_IP") or request.remote_addr
        else:
            ip = request.remote_addr
        if ip in whitelist:
            return True
    return False


def _sanitize_local_path(path: Any) -> str:
    """Only allow same-origin absolute paths as post-login targets."""
    if not isinstance(path, str) or not path:
        return "/"
    if not path.startswith("/") or path.startswith("//") or "\\" in path:
        return "/"
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in path):
        return "/"
    parsed = urlparse(path)
    if parsed.scheme or parsed.netloc:
        return "/"
    path_only = path.split("?", 1)[0].split("#", 1)[0]
    if any(segment == ".." for segment in path_only.split("/")):
        return "/"
    return path


def _get_original_path(runtime: _Runtime) -> str | None:
    """Best-effort local path to return to after login."""
    if _preferred_mime() == "text/html":
        return _sanitize_local_path(request.full_path.rstrip("?"))

    referrer = request.referrer
    if not referrer:
        return None
    client_url = urlparse(runtime.config["client"]["url"])
    ref = urlparse(referrer)
    if (ref.scheme, ref.netloc) != (client_url.scheme, client_url.netloc):
        return None
    base_path = client_url.path.rstrip("/")
    if base_path:
        if ref.path == base_path:
            path = "/"
        elif ref.path.startswith(base_path + "/"):
            path = ref.path[len(base_path):]
        else:
            return None
    else:
        path = ref.path or "/"
    if ref.query:
        path += "?" + ref.query
    return _sanitize_local_path(path)


def _redirect_uri(runtime: _Runtime) -> str:
    client_config = runtime.config["client"]
    return client_config["url"] + client_config["callback_path"]


def _build_authorize_url(runtime: _Runtime, original_path: str | None) -> str:
    """Create a one-time pending login and return the OIDC authorize URL."""
    client_config = runtime.config["client"]
    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    verifier: str | None = None
    challenge: str | None = None
    if client_config["pkce"]:
        verifier, challenge = generate_pkce_pair()

    redirect_uri = _redirect_uri(runtime)
    session[SESSION_PENDING_KEY] = {
        "state": state,
        "nonce": nonce,
        "code_verifier": verifier,
        "redirect_uri": redirect_uri,
        "original_path": _sanitize_local_path(original_path),
        "created_at": time.time(),
    }

    params: dict[str, str] = {
        "response_type": "code",
        "client_id": str(client_config["id"]),
        "redirect_uri": redirect_uri,
        "scope": client_config["scope"],
        "state": state,
        "nonce": nonce,
    }
    if client_config["acr_values"]:
        params["acr_values"] = " ".join(client_config["acr_values"])
    if challenge is not None:
        params["code_challenge"] = challenge
        params["code_challenge_method"] = "S256"

    server_config = runtime.config["server"]
    return (
        server_config["url"]
        + server_config["authorize_endpoint"]
        + "?"
        + urlencode(params)
    )


def _start_login(runtime: _Runtime) -> Any:
    """Redirect browsers to the authorize endpoint, or answer API clients 401."""
    redirect_url = _build_authorize_url(runtime, _get_original_path(runtime))
    if _preferred_mime() == "text/html":
        return redirect(redirect_url)
    payload = serialize_error_payload("authentication required", redirect_url=redirect_url)
    return jsonify(payload), 401


def _default_error_status(error: OAuthError) -> int:
    if isinstance(error, (OAuthAPIError, OAuthResultError)):
        return 502
    if isinstance(error, OAuthRequestError):
        if error.status is not None and 400 <= error.status < 500:
            return error.status
        return 502
    if error.status is not None:
        return error.status
    return 500


def _error_response(error: OAuthError, status: int | None = None) -> Any:
    if status is None:
        status = _default_error_status(error)
    if _preferred_mime() == "text/html":
        return _error_html(error.msg, error.detail), status
    payload = serialize_error_payload(error.msg, error.detail, error.code)
    return jsonify(payload), status


def _handle_route_error(runtime: _Runtime, error: OAuthError) -> Any:
    if isinstance(error, OAuthRequired):
        return _start_login(runtime)
    return _error_response(error)


def _clear_token_state(runtime: _Runtime | None) -> None:
    """Drop OAuth tokens/uid but leave an in-flight pending login untouched."""
    refresh_token = session.get(SESSION_REFRESH_TOKEN_KEY)
    for key in SessionTokenKeys:
        session.pop(key, None)
    if REQUEST_USER_KEY in g:
        g.pop(REQUEST_USER_KEY, None)
    if runtime is not None and isinstance(refresh_token, str) and refresh_token:
        runtime.refresh.invalidate(refresh_token)


def _write_tokens_to_session(tokens: TokenSet) -> None:
    session[SESSION_ACCESS_TOKEN_KEY] = tokens.access_token
    if tokens.refresh_token is None:
        session.pop(SESSION_REFRESH_TOKEN_KEY, None)
    else:
        session[SESSION_REFRESH_TOKEN_KEY] = tokens.refresh_token
    session[SESSION_TOKEN_EXPIRES_AT_KEY] = float(tokens.expires_at)
    session[SESSION_TOKEN_SCOPE_KEY] = tokens.scope


def _store_login_session(runtime: _Runtime, tokens: TokenSet, user: User,
                         claims: dict[str, Any]) -> None:
    """Persist a fully validated login. Only called after every check passed."""
    old_refresh = session.get(SESSION_REFRESH_TOKEN_KEY)
    _write_tokens_to_session(tokens)
    session[SESSION_UID_KEY] = user.id
    acr = claims.get("acr")
    if isinstance(acr, str) and acr:
        session[SESSION_ACR_KEY] = acr
    else:
        session.pop(SESSION_ACR_KEY, None)
    amr = claims.get("amr")
    session[SESSION_AMR_KEY] = list(amr) if isinstance(amr, list) else []
    if isinstance(old_refresh, str) and old_refresh and old_refresh != tokens.refresh_token:
        runtime.refresh.invalidate(old_refresh)


def _token_set_from_response(data: dict[str, Any],
                             old_refresh: str | None = None) -> TokenSet:
    expires_in = data.get("expires_in")
    if expires_in is None:
        expires_in = DEFAULT_ACCESS_TTL_SECONDS
    expires_at = time.time() + float(expires_in)
    refresh_token = data.get("refresh_token") or old_refresh
    return TokenSet(
        access_token=data["access_token"],
        refresh_token=refresh_token,
        expires_at=expires_at,
        scope=data.get("scope") or "",
    )


def _refresh_tokens(runtime: _Runtime, old_refresh: str) -> TokenSet:
    config = runtime.config

    def _do(refresh_token: str) -> TokenSet:
        try:
            data = client.request_refresh_token(config, refresh_token)
        except OAuthTokenError as exc:
            runtime.refresh.invalidate(refresh_token)
            if exc.code == "invalid_client":
                raise OAuthAPIError(
                    "OIDC client authentication failed",
                    detail=exc.detail,
                    code=exc.code,
                    status=exc.status,
                ) from exc
            raise
        return _token_set_from_response(data, old_refresh=refresh_token)

    return runtime.refresh.run(old_refresh, _do)


def _token_needs_refresh(expires_at: Any, leeway: float) -> bool:
    if expires_at is None:
        return True
    try:
        expires = float(expires_at)
    except (TypeError, ValueError):
        return True
    return time.time() + leeway >= expires


def _session_mfa_satisfied(runtime: _Runtime) -> bool:
    """Enforce ``require_mfa`` against the stored login context on every access."""
    if not runtime.config["client"]["require_mfa"]:
        return True
    return mfa_satisfied(
        {"acr": session.get(SESSION_ACR_KEY), "amr": session.get(SESSION_AMR_KEY)}
    )


def _get_valid_access_token(runtime: _Runtime) -> str:
    if not _session_mfa_satisfied(runtime):
        _clear_token_state(runtime)
        raise OAuthRequired()

    access_token = session.get(SESSION_ACCESS_TOKEN_KEY)
    expires_at = session.get(SESSION_TOKEN_EXPIRES_AT_KEY)
    refresh_token = session.get(SESSION_REFRESH_TOKEN_KEY)
    leeway = float(runtime.config["client"]["refresh_leeway_seconds"])

    if isinstance(access_token, str) and access_token and not _token_needs_refresh(expires_at, leeway):
        return access_token

    if not isinstance(refresh_token, str) or not refresh_token:
        _clear_token_state(runtime)
        raise OAuthRequired()

    try:
        tokens = _refresh_tokens(runtime, refresh_token)
    except OAuthTokenError as exc:
        # invalid_grant (or any other 4xx token rejection): the refresh grant is
        # dead (expired, revoked family, password change). Clear local state and
        # send the user through login again -- never assume refresh succeeds.
        _clear_token_state(runtime)
        raise OAuthRequired() from exc

    _write_tokens_to_session(tokens)
    return tokens.access_token


def _fetch_user(runtime: _Runtime) -> User:
    uid = session.get(SESSION_UID_KEY)
    if uid is None:
        _clear_token_state(runtime)
        raise OAuthRequired()

    config = runtime.config
    access_token = _get_valid_access_token(runtime)
    try:
        return client.request_oauth_user(config, access_token)
    except OAuthRequestError as first_error:
        if first_error.status not in (401, 403):
            raise
        # The server rejected a token we thought was usable (revoked, expired,
        # password rotated, eligibility changed). Try one refresh and retry.
        refresh_token = session.get(SESSION_REFRESH_TOKEN_KEY)
        if not isinstance(refresh_token, str) or not refresh_token:
            _clear_token_state(runtime)
            raise OAuthRequired() from first_error
        try:
            tokens = _refresh_tokens(runtime, refresh_token)
        except OAuthTokenError as exc:
            _clear_token_state(runtime)
            raise OAuthRequired() from exc
        _write_tokens_to_session(tokens)
        try:
            return client.request_oauth_user(config, tokens.access_token)
        except OAuthRequestError as second_error:
            if second_error.status in (401, 403):
                _clear_token_state(runtime)
                raise OAuthRequired() from second_error
            raise


def _oauth_callback() -> Any:
    """Handle the redirect from the OIDC provider (code + state)."""
    runtime = _get_runtime()
    config = runtime.config
    pending = session.get(SESSION_PENDING_KEY)
    state = request.args.get("state")

    try:
        # DS-01: state must match the value stored in this session, exactly.
        if not isinstance(pending, dict):
            raise OAuthStateError()
        expected_state = pending.get("state")
        if not isinstance(state, str) or not state or not isinstance(expected_state, str):
            raise OAuthStateError()
        if not secrets.compare_digest(state, expected_state):
            raise OAuthStateError()

        created_at = pending.get("created_at")
        ttl = float(config["client"]["pending_ttl_seconds"])
        if not isinstance(created_at, (int, float)) or time.time() - float(created_at) > ttl:
            session.pop(SESSION_PENDING_KEY, None)
            raise OAuthStateError("login request expired", detail="state_expired")

        # Single use: consume state/nonce/verifier before any network call.
        session.pop(SESSION_PENDING_KEY, None)

        provider_error = request.args.get("error")
        if provider_error:
            description = request.args.get("error_description") or provider_error
            status = (
                403
                if provider_error in ("access_denied", "unmet_authentication_requirements")
                else 400
            )
            raise OAuthRequestError(
                description, detail=provider_error, code=provider_error, status=status
            )

        code = request.args.get("code")
        if not isinstance(code, str) or not code:
            raise OAuthRequestError(
                "authorization code is required", code="invalid_request", status=400
            )

        redirect_uri = pending.get("redirect_uri")
        if not isinstance(redirect_uri, str) or not redirect_uri:
            redirect_uri = _redirect_uri(runtime)
        code_verifier = pending.get("code_verifier")
        if not isinstance(code_verifier, str) or not code_verifier:
            code_verifier = None

        try:
            token_data = client.request_access_token(
                config, code, redirect_uri, code_verifier
            )
        except OAuthTokenError as exc:
            if exc.code == "invalid_client":
                raise OAuthAPIError(
                    "OIDC client authentication failed",
                    detail=exc.detail,
                    code=exc.code,
                    status=exc.status,
                ) from exc
            raise

        tokens = _token_set_from_response(token_data)
        claims = runtime.verifier.verify(
            token_data.get("id_token"),
            nonce=pending.get("nonce") if isinstance(pending.get("nonce"), str) else "",
            access_token=tokens.access_token,
        )

        if config["client"]["require_mfa"] and not mfa_satisfied(claims):
            raise OAuthRequestError(
                "multi-factor authentication is required for this application",
                detail="the ID token does not prove a completed second factor",
                code="unmet_authentication_requirements",
                status=403,
            )

        user = client.request_oauth_user(config, tokens.access_token)
        _store_login_session(runtime, tokens, user, claims)
        target = _sanitize_local_path(pending.get("original_path"))
        return redirect(config["client"]["url"] + target)
    except OAuthStateError as error:
        return _error_response(error, error.status)
    except OAuthTokenError as error:
        return _error_response(error, error.status if error.status in (400, 401, 403) else 502)
    except OAuthRequestError as error:
        return _error_response(error, error.status if error.status in (400, 401, 403) else 400)
    except OAuthResultError as error:
        return _error_response(error, 400)
    except OAuthAPIError as error:
        return _error_response(error, 502)
    except OAuthError as error:
        return _error_response(error, 500)


def requires_login(f: Callable[..., Any]) -> Callable[..., Any]:
    """Protect a route and require a valid OIDC login."""

    @wraps(f)
    def wrapped(*args: Any, **kwargs: Any) -> Any:
        try:
            runtime = _get_runtime()
            user = get_user()
            if user and runtime.login_callback:
                ret = runtime.login_callback(user)
                if ret is not None:
                    return ret
            return f(*args, **kwargs)
        except OAuthError as error:
            runtime = _current_runtime_or_none()
            if runtime is None:
                return _error_response(error)
            return _handle_route_error(runtime, error)

    return wrapped


def requires_admin(f: Callable[..., Any]) -> Callable[..., Any]:
    """Protect a route and require membership of the ``admin`` group.

    Admin status comes from ``/api/account/me`` (Bearer, includes groups), per
    O3-A. Management endpoints themselves remain session-only on the auth
    server; this SDK exposes no bearer admin helpers.
    """

    @wraps(f)
    def wrapped(*args: Any, **kwargs: Any) -> Any:
        try:
            runtime = _get_runtime()
            user = get_user()
            if user and runtime.login_callback:
                ret = runtime.login_callback(user)
                if ret is not None:
                    return ret
            if user is None:
                return jsonify(serialize_error_payload("user info required")), 401
            if not user.is_admin:
                return jsonify(serialize_error_payload("admin required")), 403
            return f(*args, **kwargs)
        except OAuthError as error:
            runtime = _current_runtime_or_none()
            if runtime is None:
                return _error_response(error)
            return _handle_route_error(runtime, error)

    return wrapped


def get_user() -> User | None:
    """Return the current user, refreshing the access token when needed."""
    runtime = _get_runtime()
    if _is_oauth_skipped(runtime):
        return None
    user = g.get(REQUEST_USER_KEY)
    if user is not None:
        return user
    user = _fetch_user(runtime)
    acr = session.get(SESSION_ACR_KEY)
    user.acr = acr if isinstance(acr, str) else None
    amr = session.get(SESSION_AMR_KEY)
    user.amr = list(amr) if isinstance(amr, list) else []
    setattr(g, REQUEST_USER_KEY, user)
    return user


def get_uid() -> int | None:
    """Return the current OAuth user id from the Flask session, or None."""
    return session.get(SESSION_UID_KEY)


def get_acr() -> str | None:
    """Return the ``acr`` asserted by the ID token at login, if any."""
    value = session.get(SESSION_ACR_KEY)
    return value if isinstance(value, str) else None


def get_amr() -> list[str]:
    """Return the ``amr`` values asserted by the ID token at login."""
    value = session.get(SESSION_AMR_KEY)
    return list(value) if isinstance(value, list) else []


def clear_user() -> None:
    """Remove all OAuth data (tokens, uid, pending login) from the session."""
    runtime = _current_runtime_or_none()
    if not has_request_context():
        return
    if REQUEST_USER_KEY in g:
        g.pop(REQUEST_USER_KEY, None)
    _clear_token_state(runtime)
    session.pop(SESSION_PENDING_KEY, None)


def init_app(app: Flask, config_file: str = "oauth.config.json",
             login_callback: Callable[[User], Any] | None = None) -> None:
    """Load and validate config, then bind the OIDC callback route.

    Configuration errors raise :class:`OAuthConfigError` immediately (fail
    fast). Only the callback route is registered; v1's profile/admin redirect
    helpers are retired, and user/group management belongs to the central auth
    UI (O3-A).
    """
    config = load_oauth_config(config_file)
    runtime = _Runtime(
        config=config,
        login_callback=login_callback,
        verifier=IdTokenVerifier(config),
        refresh=RefreshCoordinator(float(config["client"]["refresh_cache_seconds"])),
    )
    app.config[CONFIG_KEY] = config
    app.extensions[RUNTIME_EXTENSION_KEY] = runtime
    app.add_url_rule(config["client"]["callback_path"], None, _oauth_callback)


__all__ = [
    "Group",
    "User",
    "OAuthConfigError",
    "clear_user",
    "get_acr",
    "get_amr",
    "get_uid",
    "get_user",
    "init_app",
    "requires_admin",
    "requires_login",
]
