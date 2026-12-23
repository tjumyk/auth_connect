"""Shared test harness: mock OIDC server, Flask client app, login/session helpers."""

from __future__ import annotations

import importlib.util
import json
import logging
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlencode, urlparse

import requests
from flask import Flask, jsonify
from werkzeug.serving import make_server

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def _load_package() -> Any:
    """Load the repository as package ``auth_connect`` regardless of dir name."""
    if "auth_connect" in sys.modules:
        return sys.modules["auth_connect"]
    parent = str(ROOT.parent)
    if ROOT.name == "auth_connect" and parent not in sys.path:
        sys.path.insert(0, parent)
    try:
        import auth_connect  # type: ignore
        return auth_connect
    except ImportError:
        spec = importlib.util.spec_from_file_location(
            "auth_connect",
            ROOT / "__init__.py",
            submodule_search_locations=[str(ROOT)],
        )
        module = importlib.util.module_from_spec(spec)
        sys.modules["auth_connect"] = module
        spec.loader.exec_module(module)
        return module


_load_package()

from auth_connect import oauth  # noqa: E402
from auth_connect.core import constants  # noqa: E402
import mock_oauth_server as mock_server  # noqa: E402

# Keep test output readable: the mock server logs one line per request.
logging.getLogger("werkzeug").setLevel(logging.ERROR)

CALLBACK_URL = "http://localhost:3000/oauth-callback"
CLIENT_URL = "http://localhost:3000"
CLIENT_ID = 101
CLIENT_SECRET = "v2-client-secret"
CLIENT_APP_SECRET = "client-app-test-secret"


def default_users() -> list[dict[str, Any]]:
    return [
        {
            "id": 1,
            "name": "Mock Admin",
            "email": "admin@mock.local",
            "nickname": "admin",
            "avatar": "",
            "mfa": True,
            "groups": [{"id": 1}],
        },
        {
            "id": 2,
            "name": "Mock User",
            "email": "user@mock.local",
            "nickname": "user",
            "avatar": "",
            "mfa": False,
            "groups": [{"id": 2}],
        },
    ]


def default_groups() -> list[dict[str, Any]]:
    return [
        {"id": 1, "name": "admin", "description": "Administrators"},
        {"id": 2, "name": "users", "description": "Regular users"},
    ]


def default_clients() -> list[dict[str, Any]]:
    return [
        {
            "id": CLIENT_ID,
            "secret": CLIENT_SECRET,
            "redirect_url": CALLBACK_URL,
        }
    ]


class MockServer:
    def __init__(self, app: Flask, url: str, config: Any, thread: threading.Thread,
                 server: Any) -> None:
        self.app = app
        self.url = url
        self.config = config
        self._thread = thread
        self._server = server

    @property
    def state(self) -> Any:
        return self.app.config["MOCK_STATE"]

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)


def start_mock_server(
    *,
    config: Any | None = None,
    users: list[dict[str, Any]] | None = None,
    groups: list[dict[str, Any]] | None = None,
    clients: list[dict[str, Any]] | None = None,
) -> MockServer:
    config = config or mock_server.MockOAuthConfig()
    app = mock_server.create_app(
        config,
        default_users() if users is None else users,
        default_groups() if groups is None else groups,
        default_clients() if clients is None else clients,
    )
    server = make_server("127.0.0.1", 0, app, threaded=True)
    port = server.server_port
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    url = "http://127.0.0.1:%d" % port
    return MockServer(app, url, config, thread, server)


def deep_merge(base: dict[str, Any], overrides: dict[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    for key, value in overrides.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = deep_merge(merged[key], value)
        else:
            merged[key] = value
    return merged


def build_config(mock_url: str, **overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "enabled": True,
        "resolve_real_ip": False,
        "whitelist": [],
        "server": {
            "url": mock_url,
            "authorize_endpoint": "/oidc/authorize",
            "token_endpoint": "/oidc/token",
            "profile_api": "/api/account/me",
            "jwks_uri": "/.well-known/jwks",
            "timeout_seconds": 5,
        },
        "client": {
            "id": CLIENT_ID,
            "secret": CLIENT_SECRET,
            "url": CLIENT_URL,
            "callback_path": "/oauth-callback",
            "scope": "openid profile email",
            "pkce": True,
            "require_mfa": False,
            "acr_values": [],
            "refresh_leeway_seconds": 30,
            "refresh_cache_seconds": 30,
            "pending_ttl_seconds": 600,
        },
    }
    return deep_merge(base, overrides)


@dataclass
class ClientApp:
    app: Flask
    config: dict[str, Any]
    config_path: Path
    _tmpdir: tempfile.TemporaryDirectory[str]

    def cleanup(self) -> None:
        self._tmpdir.cleanup()


def make_client_app(mock_url: str | None = None, login_callback: Any = None, *,
                    raw_config: dict[str, Any] | None = None,
                    write_config: bool = True,
                    init_app_kwargs: dict[str, Any] | None = None,
                    **overrides: Any) -> ClientApp:
    if raw_config is not None:
        config = raw_config
    else:
        assert mock_url is not None, "mock_url is required unless raw_config is passed"
        config = build_config(mock_url, **overrides)
    tmpdir = tempfile.TemporaryDirectory(prefix="auth_connect_test_")
    config_path = Path(tmpdir.name) / "oauth.config.json"
    if write_config:
        config_path.write_text(json.dumps(config), encoding="utf-8")

    app = Flask(__name__)
    app.secret_key = CLIENT_APP_SECRET

    @app.route("/protected")
    @oauth.requires_login
    def protected() -> Any:
        user = oauth.get_user()
        return jsonify(
            user=user.to_dict() if user is not None else None,
            uid=oauth.get_uid(),
            acr=oauth.get_acr(),
            amr=oauth.get_amr(),
        )

    @app.route("/admin")
    @oauth.requires_admin
    def admin() -> Any:
        return jsonify(ok=True, uid=oauth.get_uid())

    @app.route("/logout-test")
    def logout_test() -> Any:
        oauth.clear_user()
        return jsonify(cleared=True)

    @app.route("/acr-debug")
    def acr_debug() -> Any:
        return jsonify(acr=oauth.get_acr(), amr=oauth.get_amr())

    @app.route("/skip-status")
    def skip_status() -> Any:
        return jsonify(
            skipped=oauth.is_oauth_skipped(),
            alias=oauth._is_oauth_skipped(),
            alias_is_same=(oauth._is_oauth_skipped is oauth.is_oauth_skipped),
        )

    try:
        oauth.init_app(
            app,
            config_file=str(config_path),
            login_callback=login_callback,
            **(init_app_kwargs or {}),
        )
    except Exception:
        tmpdir.cleanup()
        raise
    return ClientApp(app=app, config=config, config_path=config_path, _tmpdir=tmpdir)


def query_dict(url: str) -> dict[str, str]:
    parsed = urlparse(url)
    return {key: values[0] for key, values in parse_qs(parsed.query).items()}


@dataclass
class LoginResult:
    login_response: Any
    authorize_url: str
    authorize_params: dict[str, str]
    authorize_response: Any
    callback_url: str
    callback_response: Any


def begin_login(client: Any, path: str = "/protected", headers: dict[str, str] | None = None) -> tuple[Any, str, dict[str, str]]:
    response = client.get(path, headers=headers or {})
    assert response.status_code == 302, (
        "expected redirect to authorize, got %s: %s" % (response.status_code, response.data[:300])
    )
    location = response.headers["Location"]
    return response, location, query_dict(location)


def start_pending_login(app: Flask, client: Any, mock_url: str, *,
                        original_path: str = "/protected",
                        acr_values: str | None = None) -> str:
    """Create a pending login in an existing (logged-in) session.

    Used to exercise a re-login callback while the session still holds valid
    tokens (for D-8: a failed re-login must preserve or clear them by rule).
    """
    from auth_connect.core.oidc import generate_pkce_pair
    import secrets as _secrets

    state = _secrets.token_urlsafe(32)
    nonce = _secrets.token_urlsafe(32)
    verifier, challenge = generate_pkce_pair()
    params = {
        "response_type": "code",
        "client_id": str(CLIENT_ID),
        "redirect_uri": CALLBACK_URL,
        "scope": "openid profile email",
        "state": state,
        "nonce": nonce,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    if acr_values:
        params["acr_values"] = acr_values
    authorize_url = mock_url.rstrip("/") + "/oidc/authorize?" + urlencode(params)
    data = read_session(app, client)
    data[constants.SESSION_PENDING_KEY] = {
        "state": state,
        "nonce": nonce,
        "code_verifier": verifier,
        "redirect_uri": CALLBACK_URL,
        "original_path": original_path,
        "created_at": time.time(),
    }
    write_session(app, client, data)
    return authorize_url


def authorize_at_mock(authorize_url: str, user_id: int = 1) -> Any:
    sep = "&" if "?" in authorize_url else "?"
    url = authorize_url + sep + urlencode({"user_id": str(user_id)})
    return requests.get(url, allow_redirects=False, timeout=10)


def login(client: Any, mock_url: str, user_id: int = 1,
          path: str = "/protected") -> LoginResult:
    login_response, authorize_url, params = begin_login(client, path)
    authorize_response = authorize_at_mock(authorize_url, user_id)
    assert authorize_response.status_code == 302, (
        "mock authorize did not redirect: %s %s" % (authorize_response.status_code, authorize_response.data[:300])
    )
    callback_url = authorize_response.headers["Location"]
    parsed = urlparse(callback_url)
    assert parsed.netloc == "localhost:3000", "unexpected callback host: %s" % callback_url
    callback_path = parsed.path + ("?" + parsed.query if parsed.query else "")
    callback_response = client.get(callback_path)
    return LoginResult(
        login_response=login_response,
        authorize_url=authorize_url,
        authorize_params=params,
        authorize_response=authorize_response,
        callback_url=callback_url,
        callback_response=callback_response,
    )


def callback_path_from(url: str) -> str:
    parsed = urlparse(url)
    return parsed.path + ("?" + parsed.query if parsed.query else "")


def read_session(app: Flask, client: Any) -> dict[str, Any]:
    cookie = client.get_cookie("session")
    if cookie is None:
        return {}
    serializer = app.session_interface.get_signing_serializer(app)
    return serializer.loads(cookie.value)


def write_session(app: Flask, client: Any, data: dict[str, Any]) -> None:
    serializer = app.session_interface.get_signing_serializer(app)
    client.set_cookie("session", serializer.dumps(data))


def session_cookie_value(client: Any) -> str:
    cookie = client.get_cookie("session")
    assert cookie is not None, "expected a session cookie"
    return cookie.value


def force_token_expiry(app: Flask, client: Any, seconds_ago: float = 10.0) -> dict[str, Any]:
    data = read_session(app, client)
    data[constants.SESSION_TOKEN_EXPIRES_AT_KEY] = time.time() - seconds_ago
    write_session(app, client, data)
    return data


def concurrent_gets(app: Flask, session_cookie: str, path: str,
                    count: int = 6) -> list[Any]:
    results: list[Any] = [None] * count
    barrier = threading.Barrier(count)

    def worker(index: int) -> None:
        client = app.test_client()
        client.set_cookie("session", session_cookie)
        barrier.wait(timeout=10)
        results[index] = client.get(path)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(count)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=20)
    return results


def token_requests(state: Any, grant_type: str | None = None) -> list[dict[str, Any]]:
    entries = [e for e in state.request_log if e["path"] == "/oidc/token"]
    if grant_type is not None:
        entries = [e for e in entries if e["grant_type"] == grant_type]
    return entries


def account_requests(state: Any) -> list[dict[str, Any]]:
    return [e for e in state.request_log if e["path"] == "/api/account/me"]
