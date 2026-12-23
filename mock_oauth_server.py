"""Development mock of the auth server's OIDC provider (auth_connect v2).

Implements the contract auth_connect v2 relies on:

- GET  /.well-known/openid-configuration  — discovery metadata
- GET  /.well-known/jwks                  — RS256 public signing key
- GET  /oidc/authorize                    — authorization code flow (+ optional S256 PKCE)
- POST /oidc/token                        — authorization_code / refresh_token grant
                                            (client credentials in form body or Basic;
                                            query-string credentials are ignored)
- GET  /api/account/me                    — profile with groups (Bearer only)
- GET  /oidc/userinfo                     — standard claims (Bearer only, no groups)
- GET  /login, /logout, /                 — browser convenience for local development

The retired v1 routes (/oauth/connect, /api/oauth/token, bearer /api/admin/*)
are intentionally not implemented. Admin management belongs to the central UI;
the mock exposes no admin API.

Access tokens, refresh tokens and authorization codes are in-memory; restarting
the server invalidates them. Refresh tokens rotate once and replay outside a
short grace window revokes the family, mirroring the real provider.
"""

from __future__ import annotations

import base64
import hashlib
import html
import json
import os
import secrets
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from flask import Flask, Response, jsonify, redirect, request, session

MFA_ACR = "https://refeds.org/profile/mfa"
_SESSION_USER_ID_KEY = "mock_user_id"
_DEFAULT_CONFIG_PATH = Path(__file__).resolve().parent.parent / "oauth.mock.config.json"
_ID_TOKEN_TTL_SECONDS = 300
_AUTH_CODE_TTL_SECONDS = 60
_GRACE_SECONDS = 3.0
_SIGNING_KID = "mock-oidc-1"


@dataclass
class MockOAuthConfig:
    host: str = "0.0.0.0"
    port: int = 8077
    client_id: int = 101
    client_secret: str = "someLongSecret"
    default_redirect_url: str = "http://localhost:8888/oauth-callback"
    issuer: str | None = None
    access_ttl_seconds: int = 3600
    refresh_ttl_seconds: int = 30 * 24 * 3600
    # Simulate a provider that still ignores acr_values (the current auth
    # backend until D2-2 lands): MFA users get level-1 claims, so a client with
    # require_mfa must fail closed.
    ignore_acr_values: bool = False
    # 401 is RFC 6750; set to 403 to mirror utils/session.py's current
    # OAuthServiceError mapping on /api/account/me.
    invalid_token_status: int = 401
    grace_seconds: float = _GRACE_SECONDS
    secret_key: str = "mock-oauth-dev-secret"
    # Test hooks for token-endpoint failures (D-8). Each is ``(error, status)``;
    # set to None to restore normal behaviour. The refresh hook runs before the
    # token is touched, so tests can simulate 429/400/invalid_client and retry.
    forced_refresh_error: tuple[str, int] | None = None
    forced_refresh_retry_after: str | None = None
    forced_code_error: tuple[str, int] | None = None
    forced_code_retry_after: str | None = None
    # Test hooks for S-8 (profile id vs ID token sub). ``omit_id_token_sub``
    # drops the claim entirely; ``id_token_sub_override`` replaces it.
    omit_id_token_sub: bool = False
    id_token_sub_override: str | None = None


@dataclass
class _Store:
    """In-memory token store + sanitized request log for tests."""

    lock: threading.RLock = field(default_factory=threading.RLock)
    auth_codes: dict[str, dict[str, Any]] = field(default_factory=dict)
    used_codes: set[str] = field(default_factory=set)
    access_tokens: dict[str, dict[str, Any]] = field(default_factory=dict)
    refresh_tokens: dict[str, dict[str, Any]] = field(default_factory=dict)
    request_log: list[dict[str, Any]] = field(default_factory=list)

    def revoke_all(self) -> None:
        """Invalidate every access/refresh token (simulates Q2 full revocation)."""
        with self.lock:
            now = time.time()
            self.access_tokens.clear()
            for row in self.refresh_tokens.values():
                row["revoked_at"] = now

    def revoke_access_only(self) -> None:
        """Drop all access tokens but leave refresh tokens usable."""
        with self.lock:
            self.access_tokens.clear()

    def expire_access_only(self) -> None:
        """Make every access token expired while refresh tokens stay usable."""
        with self.lock:
            for row in self.access_tokens.values():
                row["expires_at"] = time.time() - 1


def _b64url_sha256(value: str) -> str:
    digest = hashlib.sha256(value.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _at_hash(access_token: str) -> str:
    digest = hashlib.sha256(access_token.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest[:16]).rstrip(b"=").decode("ascii")


def _html_escape(value: Any) -> str:
    return html.escape(str(value))


def _load_mock_data(config_path: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    with open(config_path, encoding="utf-8") as handle:
        data = json.load(handle)
    return data.get("users") or [], data.get("groups") or [], data.get("clients") or []


def _expand_user_groups(users: list[dict[str, Any]], groups: list[dict[str, Any]]) -> None:
    groups_by_id = {int(g["id"]): dict(g) for g in groups}
    for user in users:
        raw = user.get("groups") or []
        ids: list[int] = []
        for item in raw:
            if isinstance(item, dict):
                gid = item.get("id")
            else:
                gid = item
            if gid is not None:
                ids.append(int(gid))
        user["groups"] = [groups_by_id[gid] for gid in ids if gid in groups_by_id]
        user.setdefault("mfa", False)
        user.setdefault("is_active", True)
        user.setdefault("nickname", None)
        user.setdefault("avatar", "")


def load_mock_oauth_config(
    config_path: Path | str | None = None,
) -> tuple[MockOAuthConfig, list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Load server config (with env overrides) plus users, groups and clients."""
    path = Path(config_path) if config_path else _DEFAULT_CONFIG_PATH
    users, groups, clients = _load_mock_data(path)
    _expand_user_groups(users, groups)

    default_client = clients[0] if clients else {
        "id": 101,
        "secret": "someLongSecret",
        "redirect_url": "http://localhost:8888/oauth-callback",
    }
    client_id = int(os.environ.get("MOCK_OAUTH_CLIENT_ID", str(default_client["id"])))
    matching = next((c for c in clients if int(c["id"]) == client_id), default_client)
    client_secret = os.environ.get("MOCK_OAUTH_CLIENT_SECRET", matching.get("secret", "someLongSecret"))
    redirect_url = os.environ.get("MOCK_OAUTH_REDIRECT_URL", matching.get("redirect_url", "http://localhost:8888/oauth-callback"))

    config = MockOAuthConfig(
        port=int(os.environ.get("MOCK_OAUTH_PORT", "8077")),
        client_id=client_id,
        client_secret=client_secret,
        default_redirect_url=redirect_url,
        issuer=os.environ.get("MOCK_OAUTH_ISSUER") or None,
        access_ttl_seconds=int(os.environ.get("MOCK_OAUTH_ACCESS_TTL", "3600")),
        refresh_ttl_seconds=int(os.environ.get("MOCK_OAUTH_REFRESH_TTL", str(30 * 24 * 3600))),
        ignore_acr_values=os.environ.get("MOCK_OAUTH_IGNORE_ACR", "").lower() in ("1", "true", "yes"),
        secret_key=os.environ.get("MOCK_OAUTH_SECRET_KEY", "mock-oauth-dev-secret"),
    )
    # Keep the client list consistent with environment overrides so
    # ``python auth_connect/mock_oauth_server.py`` honours them end to end.
    configured = next((c for c in clients if int(c.get("id", -1)) == config.client_id), None)
    if configured is None:
        clients.append({
            "id": config.client_id,
            "secret": config.client_secret,
            "redirect_url": config.default_redirect_url,
        })
    else:
        configured["secret"] = config.client_secret
        configured["redirect_url"] = config.default_redirect_url
    return config, users, groups, clients


def _generate_signing_key() -> Any:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _build_jwks(signing_key: Any) -> dict[str, Any]:
    jwk = jwt.algorithms.RSAAlgorithm.to_jwk(signing_key.public_key(), as_dict=True)
    jwk.update({"kid": _SIGNING_KID, "use": "sig", "alg": "RS256"})
    return {"keys": [jwk]}


def create_app(
    config: MockOAuthConfig | None = None,
    users: list[dict[str, Any]] | None = None,
    groups: list[dict[str, Any]] | None = None,
    clients: list[dict[str, Any]] | None = None,
    signing_key: Any | None = None,
) -> Flask:
    """Build the mock OIDC Flask app. Useful for tests (bind with a WSGI server)."""
    config = config or MockOAuthConfig()
    if users is None or groups is None or clients is None:
        try:
            _cfg, file_users, file_groups, file_clients = load_mock_oauth_config()
        except FileNotFoundError:
            file_users, file_groups, file_clients = [], [], []
        users = file_users if users is None else users
        groups = file_groups if groups is None else groups
        clients = file_clients if clients is None else clients
    _expand_user_groups(users, groups)
    if not clients:
        clients = [{
            "id": config.client_id,
            "secret": config.client_secret,
            "redirect_url": config.default_redirect_url,
        }]

    clients_by_id: dict[int, dict[str, Any]] = {}
    for client in clients:
        cid = int(client["id"])
        clients_by_id[cid] = {
            "id": cid,
            "secret": str(client.get("secret") or config.client_secret),
            "redirect_url": str(client.get("redirect_url") or config.default_redirect_url),
        }
    if config.client_id not in clients_by_id:
        clients_by_id[config.client_id] = {
            "id": config.client_id,
            "secret": config.client_secret,
            "redirect_url": config.default_redirect_url,
        }
    users_by_id = {int(u["id"]): u for u in users}

    signing_key = signing_key or _generate_signing_key()
    jwks = _build_jwks(signing_key)
    store = _Store()

    app = Flask(__name__)
    app.secret_key = config.secret_key
    app.config["MOCK_STATE"] = store
    app.config["MOCK_CONFIG"] = config

    # ---- helpers ---------------------------------------------------------

    def issuer() -> str:
        if config.issuer:
            return config.issuer.rstrip("/")
        return request.host_url.rstrip("/")

    def user_public(user: dict[str, Any]) -> dict[str, Any]:
        """Application shape accepted by auth_connect's /api/account/me parser."""
        avatar = user.get("avatar") or ""
        return {
            "id": int(user["id"]),
            "name": user["name"],
            "email": user["email"],
            "nickname": user.get("nickname"),
            "avatar": avatar,
            "groups": user.get("groups") or [],
        }

    def sign_id_token(claims: dict[str, Any]) -> str:
        return jwt.encode(claims, signing_key, algorithm="RS256",
                          headers={"kid": _SIGNING_KID})

    def no_store(response: Response) -> Response:
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
        return response

    def redirect_error(redirect_uri: str, error: str, description: str,
                       state: str | None) -> Any:
        params: dict[str, str] = {"error": error, "error_description": description}
        if state:
            params["state"] = state
        sep = "&" if "?" in redirect_uri else "?"
        return redirect(redirect_uri + sep + urlencode(params))

    def token_error(error: str, description: str, status: int = 400) -> Any:
        response = jsonify(error=error, error_description=description)
        response = no_store(response)
        return response, status

    def forced_token_error(error: str, status: int, retry_after: str | None) -> Any:
        response, status_code = token_error(
            error, "forced token endpoint error for tests", status=status
        )
        if retry_after:
            response.headers["Retry-After"] = retry_after
        return response, status_code

    def _client_from_credentials() -> dict[str, Any] | None:
        auth = request.authorization
        if auth and auth.type == "basic":
            raw_id, secret = auth.username or "", auth.password or ""
        else:
            raw_id = request.form.get("client_id", "")
            secret = request.form.get("client_secret", "")
        try:
            client_id = int(raw_id)
        except (TypeError, ValueError):
            return None
        client = clients_by_id.get(client_id)
        if client is None:
            return None
        if not secrets.compare_digest(str(secret), client["secret"]):
            return None
        return client

    def _bearer_token() -> str | None:
        header = request.headers.get("Authorization", "")
        parts = header.strip().split(None, 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            return None
        return parts[1]

    def _bearer_error(description: str) -> Any:
        if config.invalid_token_status == 403:
            return jsonify(msg=description, detail="access_token"), 403
        response = jsonify(msg=description, detail="access_token")
        response.headers["WWW-Authenticate"] = 'Bearer error="invalid_token"'
        return response, 401

    def _require_bearer() -> tuple[dict[str, Any] | None, Any]:
        token = _bearer_token()
        if not token:
            return None, _bearer_error("bearer token is required")
        with store.lock:
            row = store.access_tokens.get(token)
            if row is None or row.get("revoked_at") is not None or row["expires_at"] <= time.time():
                return None, _bearer_error("invalid or expired access token")
        return row, None

    def _issue_pair(client_id: int, user_id: int, scope: str, family: str,
                    acr: str | None = None,
                    amr: list[str] | None = None) -> tuple[str, str]:
        access = secrets.token_urlsafe(32)
        refresh = secrets.token_urlsafe(32)
        now = time.time()
        with store.lock:
            store.access_tokens[access] = {
                "client_id": client_id,
                "user_id": user_id,
                "scope": scope,
                "acr": acr,
                "amr": list(amr or []),
                "family": family,
                "expires_at": now + config.access_ttl_seconds,
                "issued_at": now,
            }
            store.refresh_tokens[refresh] = {
                "client_id": client_id,
                "user_id": user_id,
                "scope": scope,
                "acr": acr,
                "amr": list(amr or []),
                "family": family,
                "used": False,
                "used_at": None,
                "successor": None,
                "revoked_at": None,
                "expires_at": now + config.refresh_ttl_seconds,
            }
        return access, refresh

    # ---- sanitized request log (never stores tokens/secrets) -------------

    @app.before_request
    def _record_request() -> None:
        if request.path not in ("/oidc/token", "/api/account/me", "/oidc/userinfo"):
            return
        auth_header = request.headers.get("Authorization", "")
        scheme = auth_header.strip().split(None, 1)[0].lower() if auth_header.strip() else ""
        entry = {
            "method": request.method,
            "path": request.path,
            "query": request.query_string.decode("utf-8", "replace"),
            "auth_scheme": scheme,
            "has_auth_header": bool(auth_header),
            "form_keys": sorted(request.form.keys()),
            "grant_type": request.form.get("grant_type"),
        }
        with store.lock:
            store.request_log.append(entry)

    # ---- browser convenience (dev only) ----------------------------------

    def _picker_rows(link_base: str, params: dict[str, str]) -> str:
        rows = []
        for user in users:
            query = {**params, "user_id": str(user["id"])}
            qs = urlencode({k: v for k, v in query.items() if v})
            rows.append(
                '<li><a href="%s?%s">%s</a></li>'
                % (_html_escape(link_base), _html_escape(qs), _html_escape(user.get("name") or user["id"]))
            )
        return "".join(rows)

    def _authorize_picker_html() -> str:
        params = {k: v for k, v in request.args.items() if k not in ("user_id",)}
        rows = _picker_rows(request.path, params)
        return (
            "<!DOCTYPE html><html><head><meta charset='utf-8'><title>Mock OIDC - Choose user</title></head>"
            "<body><h1>Mock OIDC</h1><p>Choose a user to sign in as:</p><ul>"
            + rows
            + "</ul></body></html>"
        )

    @app.route("/", methods=["GET"])
    def index() -> Any:
        uid = session.get(_SESSION_USER_ID_KEY)
        user = users_by_id.get(int(uid)) if uid is not None else None
        if user is None:
            rows = []
            for candidate in users:
                rows.append(
                    '<li><a href="/login?user_id=%d">%s</a></li>'
                    % (candidate["id"], _html_escape(candidate["name"]))
                )
            return Response(
                "<!DOCTYPE html><html><body><h1>Mock OIDC</h1><ul>" + "".join(rows) + "</ul></body></html>",
                mimetype="text/html",
            )
        return Response(
            "<!DOCTYPE html><html><body><h1>Mock OIDC</h1><p>Signed in as <strong>%s</strong> "
            "(id=%s).</p><p><a href='/logout'>Log out</a></p></body></html>"
            % (_html_escape(user["name"]), user["id"]),
            mimetype="text/html",
        )

    @app.route("/login", methods=["GET"])
    def login() -> Any:
        user_id = request.args.get("user_id", type=int)
        if user_id is not None and user_id in users_by_id:
            session[_SESSION_USER_ID_KEY] = user_id
        return redirect("/")

    @app.route("/logout", methods=["GET"])
    def logout() -> Any:
        session.pop(_SESSION_USER_ID_KEY, None)
        return redirect("/")

    # ---- discovery / JWKS ------------------------------------------------

    @app.route("/.well-known/openid-configuration", methods=["GET"])
    def discovery() -> Any:
        base = issuer()
        return jsonify(
            issuer=base,
            authorization_endpoint=base + "/oidc/authorize",
            token_endpoint=base + "/oidc/token",
            userinfo_endpoint=base + "/oidc/userinfo",
            jwks_uri=base + "/.well-known/jwks",
            response_types_supported=["code"],
            subject_types_supported=["public"],
            id_token_signing_alg_values_supported=["RS256"],
            scopes_supported=["openid", "profile", "email"],
            token_endpoint_auth_methods_supported=["client_secret_basic", "client_secret_post"],
            code_challenge_methods_supported=["S256"],
            grant_types_supported=["authorization_code", "refresh_token"],
            claims_supported=[
                "sub", "iss", "aud", "exp", "iat", "nonce", "auth_time",
                "name", "preferred_username", "email", "email_verified",
                "picture", "acr", "amr",
            ],
            acr_values_supported=[MFA_ACR],
        )

    @app.route("/.well-known/jwks", methods=["GET"])
    def jwks_endpoint() -> Any:
        return jsonify(jwks)

    # ---- authorize -------------------------------------------------------

    @app.route("/oidc/authorize", methods=["GET"])
    def authorize() -> Any:
        args = request.args
        raw_client_id = args.get("client_id")
        try:
            client_id = int(raw_client_id or 0)
        except (TypeError, ValueError):
            return jsonify(error="unauthorized_client", error_description="client_id must be an integer"), 400
        client = clients_by_id.get(client_id)
        if client is None:
            return jsonify(error="unauthorized_client", error_description="unknown client_id"), 400

        redirect_uri = args.get("redirect_uri", "")
        if not redirect_uri or redirect_uri != client["redirect_url"]:
            # Never redirect to an unvalidated redirect_uri (RFC 6749 4.1.2.1).
            return jsonify(error="invalid_request", error_description="redirect_uri not registered"), 400

        state = args.get("state")
        nonce = args.get("nonce")

        if args.get("response_type") != "code":
            return redirect_error(redirect_uri, "unsupported_response_type",
                                  "only response_type=code is supported", state)
        scope = args.get("scope", "")
        if "openid" not in scope.split():
            return redirect_error(redirect_uri, "invalid_scope",
                                  "scope must contain openid", state)
        challenge = args.get("code_challenge")
        method = args.get("code_challenge_method")
        if challenge and method != "S256":
            return redirect_error(redirect_uri, "invalid_request",
                                  "only S256 is supported", state)
        if not challenge and method:
            return redirect_error(redirect_uri, "invalid_request",
                                  "code_challenge_method without code_challenge", state)
        if args.get("request") or args.get("request_uri"):
            return redirect_error(redirect_uri, "request_not_supported",
                                  "request objects are not supported", state)

        user_id = args.get("user_id", type=int)
        if user_id is None:
            session_uid = session.get(_SESSION_USER_ID_KEY)
            if session_uid is not None:
                user_id = int(session_uid)
        if user_id is None:
            if args.get("prompt") == "none":
                return redirect_error(redirect_uri, "login_required",
                                      "no active login", state)
            return Response(_authorize_picker_html(), mimetype="text/html")
        user = users_by_id.get(int(user_id))
        if user is None:
            return redirect_error(redirect_uri, "invalid_request",
                                  "unknown user_id", state)
        if not user.get("is_active", True):
            return redirect_error(redirect_uri, "access_denied",
                                  "user is inactive", state)

        session[_SESSION_USER_ID_KEY] = int(user_id)

        requested_acr = (args.get("acr_values") or "").split()
        acr: str | None = None
        amr = ["pwd"]
        if MFA_ACR in requested_acr and not config.ignore_acr_values:
            if user.get("mfa"):
                acr = MFA_ACR
                amr = ["pwd", "otp"]
            else:
                return redirect_error(
                    redirect_uri,
                    "unmet_authentication_requirements",
                    "multi-factor authentication is required but this user has no second factor",
                    state,
                )

        code = secrets.token_urlsafe(32)
        now = time.time()
        with store.lock:
            store.auth_codes[code] = {
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "user_id": int(user_id),
                "scope": scope,
                "nonce": nonce,
                "code_challenge": challenge,
                "acr": acr,
                "amr": amr,
                "auth_time": int(now),
                "expires_at": now + _AUTH_CODE_TTL_SECONDS,
            }
        params = {"code": code}
        if state:
            params["state"] = state
        sep = "&" if "?" in redirect_uri else "?"
        return redirect(redirect_uri + sep + urlencode(params))

    # ---- token -----------------------------------------------------------

    @app.route("/oidc/token", methods=["POST"])
    def token() -> Any:
        client = _client_from_credentials()
        if client is None:
            return token_error("invalid_client", "client authentication failed", status=401)

        grant_type = request.form.get("grant_type")
        if grant_type == "authorization_code":
            return _grant_authorization_code(client)
        if grant_type == "refresh_token":
            return _grant_refresh_token(client)
        return token_error("unsupported_grant_type", "only authorization_code and refresh_token are supported")

    def _grant_authorization_code(client: dict[str, Any]) -> Any:
        if config.forced_code_error is not None:
            error_code, error_status = config.forced_code_error
            return forced_token_error(
                error_code, error_status, config.forced_code_retry_after
            )
        code = request.form.get("code", "")
        redirect_uri = request.form.get("redirect_uri", "")
        if not code:
            return token_error("invalid_request", "code is required")
        with store.lock:
            if code in store.used_codes:
                return token_error("invalid_grant", "authorization code already used")
            record = store.auth_codes.pop(code, None)
            if record is None:
                return token_error("invalid_grant", "authorization code invalid")
            store.used_codes.add(code)
        if record["client_id"] != client["id"]:
            return token_error("invalid_grant", "code was issued to another client")
        if redirect_uri != record["redirect_uri"]:
            return token_error("invalid_grant", "redirect_uri mismatch")
        if record["expires_at"] <= time.time():
            return token_error("invalid_grant", "authorization code expired")
        if record["code_challenge"]:
            verifier = request.form.get("code_verifier", "")
            if not verifier:
                return token_error("invalid_grant", "code_verifier required")
            if not secrets.compare_digest(_b64url_sha256(verifier), record["code_challenge"]):
                return token_error("invalid_grant", "code_verifier mismatch")

        family = secrets.token_urlsafe(16)
        access, refresh = _issue_pair(
            client["id"], record["user_id"], record["scope"], family,
            acr=record["acr"], amr=record["amr"],
        )
        now = int(time.time())
        claims: dict[str, Any] = {
            "iss": issuer(),
            "aud": str(client["id"]),
            "exp": now + _ID_TOKEN_TTL_SECONDS,
            "iat": now,
            "auth_time": record["auth_time"],
            "amr": list(record["amr"]),
            "at_hash": _at_hash(access),
        }
        if not config.omit_id_token_sub:
            claims["sub"] = (
                config.id_token_sub_override
                if config.id_token_sub_override is not None
                else str(record["user_id"])
            )
        if record["acr"] is not None:
            claims["acr"] = record["acr"]
        if record["nonce"]:
            claims["nonce"] = record["nonce"]
        id_token = sign_id_token(claims)
        response = jsonify(
            access_token=access,
            token_type="Bearer",
            expires_in=config.access_ttl_seconds,
            refresh_token=refresh,
            id_token=id_token,
            scope=record["scope"],
        )
        return no_store(response)

    def _grant_refresh_token(client: dict[str, Any]) -> Any:
        if config.forced_refresh_error is not None:
            error_code, error_status = config.forced_refresh_error
            return forced_token_error(
                error_code, error_status, config.forced_refresh_retry_after
            )
        value = request.form.get("refresh_token", "")
        if not value:
            return token_error("invalid_request", "refresh_token is required")
        now = time.time()
        with store.lock:
            row = store.refresh_tokens.get(value)
            if row is None or row["client_id"] != client["id"]:
                return token_error("invalid_grant", "refresh token invalid")
            if row.get("revoked_at") is not None:
                return token_error("invalid_grant", "refresh token revoked")
            if row["expires_at"] <= now:
                return token_error("invalid_grant", "refresh token expired")
            if row["used"]:
                used_at = row.get("used_at") or 0.0
                successor = row.get("successor")
                if successor and now - used_at <= config.grace_seconds:
                    # Lost a concurrent race inside the grace window: idempotent.
                    access, refresh = successor
                    return no_store(jsonify(
                        access_token=access,
                        token_type="Bearer",
                        expires_in=config.access_ttl_seconds,
                        refresh_token=refresh,
                        scope=row["scope"],
                    ))
                # Replay outside the grace window: revoke the whole family.
                family = row["family"]
                for candidate in store.refresh_tokens.values():
                    if candidate["family"] == family and candidate.get("revoked_at") is None:
                        candidate["revoked_at"] = now
                for token_value, access_row in list(store.access_tokens.items()):
                    if access_row["family"] == family:
                        store.access_tokens.pop(token_value, None)
                return token_error("invalid_grant", "refresh token reuse detected; family revoked")

            row["used"] = True
            row["used_at"] = now
            access, refresh = _issue_pair(
                client["id"], row["user_id"], row["scope"], row["family"],
                acr=row["acr"], amr=row["amr"],
            )
            row["successor"] = (access, refresh)
            return no_store(jsonify(
                access_token=access,
                token_type="Bearer",
                expires_in=config.access_ttl_seconds,
                refresh_token=refresh,
                scope=row["scope"],
            ))

    # ---- account / userinfo ---------------------------------------------

    @app.route("/api/account/me", methods=["GET"])
    def account_me() -> Any:
        row, err = _require_bearer()
        if err is not None:
            return err
        user = users_by_id.get(row["user_id"])
        if user is None:
            return jsonify(msg="user not found", detail="id"), 404
        if not user.get("is_active", True):
            return jsonify(msg="inactive user"), 403
        return no_store(jsonify(user_public(user)))

    @app.route("/oidc/userinfo", methods=["GET"])
    def userinfo() -> Any:
        row, err = _require_bearer()
        if err is not None:
            return err
        user = users_by_id.get(row["user_id"])
        if user is None:
            return jsonify(msg="user not found"), 404
        body: dict[str, Any] = {
            "sub": str(user["id"]),
            "name": user["name"],
            "preferred_username": user["name"],
            "email": user["email"],
            "email_verified": bool(user.get("is_email_confirmed", True)),
        }
        avatar = user.get("avatar") or ""
        if avatar.startswith("http://") or avatar.startswith("https://"):
            body["picture"] = avatar
        return no_store(jsonify(body))

    return app


def main() -> None:
    config, users, groups, clients = load_mock_oauth_config()
    if not users:
        raise SystemExit("oauth.mock.config.json must define at least one user")
    app = create_app(config, users, groups, clients)
    issuer_url = config.issuer or ("http://localhost:%d" % config.port)
    print("Mock OIDC server: %s" % issuer_url)
    print("  Authorize: GET  %s/oidc/authorize" % issuer_url)
    print("  Token:     POST %s/oidc/token" % issuer_url)
    print("  Profile:   GET  %s/api/account/me (Bearer)" % issuer_url)
    print("  Discovery: GET  %s/.well-known/openid-configuration" % issuer_url)
    app.run(host=config.host, port=config.port, debug=False, threaded=True)


if __name__ == "__main__":
    main()
