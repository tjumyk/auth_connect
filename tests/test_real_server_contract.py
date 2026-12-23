"""D-9: optional contract tests against a real auth server.

These tests are skipped unless ``AUTH_CONNECT_REAL_URL`` is set, so the default
``unittest discover`` run stays hermetic (mock server only). See README
"Real-server contract tests (D-9)" for the environment variables and how to
provision a test client/account.

Covered against the real service:
- discovery metadata, issuer and public RS256 JWKS;
- real login (password + TOTP when the account has MFA) through the SDK;
- ``/api/account/me`` with ``Authorization: Bearer`` (query tokens rejected);
- ID token ``acr``/``amr`` truthfulness and ``require_mfa`` (success for an
  MFA account, ``unmet_authentication_requirements`` for a non-MFA account);
- refresh-token rotation through the SDK against the real token endpoint.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import struct
import tempfile
import time
import unittest
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse
from unittest.mock import patch

import requests
from flask import Flask, jsonify

import _support as s
from auth_connect import oauth
from auth_connect.core import constants

MFA_ACR = constants.MFA_ACR

ENV_URL = "AUTH_CONNECT_REAL_URL"
ENV_ISSUER = "AUTH_CONNECT_REAL_ISSUER"
ENV_CLIENT_ID = "AUTH_CONNECT_REAL_CLIENT_ID"
ENV_CLIENT_SECRET = "AUTH_CONNECT_REAL_CLIENT_SECRET"
ENV_REDIRECT_URI = "AUTH_CONNECT_REAL_REDIRECT_URI"
ENV_USERNAME = "AUTH_CONNECT_REAL_USERNAME"
ENV_PASSWORD = "AUTH_CONNECT_REAL_PASSWORD"
ENV_TOTP_SECRET = "AUTH_CONNECT_REAL_TOTP_SECRET"
ENV_TIMEOUT = "AUTH_CONNECT_REAL_TIMEOUT"

DEFAULT_SCOPE = "openid profile email"
DEFAULT_TIMEOUT = 15.0
REAL_FLASK_SECRET = "auth-connect-real-contract-test-secret"


class _SkipContractTest(unittest.SkipTest):
    """Raised when the environment cannot satisfy a contract precondition."""


def _env(name: str) -> str:
    return os.environ.get(name, "").strip()


def _env_raw(name: str) -> str:
    return os.environ.get(name, "")


def _timeout() -> float:
    raw = _env(ENV_TIMEOUT)
    if not raw:
        return DEFAULT_TIMEOUT
    try:
        value = float(raw)
    except ValueError:
        return DEFAULT_TIMEOUT
    return value if value > 0 else DEFAULT_TIMEOUT


def _totp(secret: str, at: float | None = None) -> str:
    """RFC 6238 TOTP compatible with the auth server (SHA1, 30s, 6 digits)."""
    clean = re.sub(r"\s+", "", secret).upper()
    padded = clean + "=" * ((8 - len(clean) % 8) % 8)
    key = base64.b32decode(padded)
    counter = int((at if at is not None else time.time()) // 30)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return "%06d" % (value % 1_000_000)


def _wait_next_totp_step() -> None:
    """The server accepts each time step once (M3); wait for the next one."""
    now = time.time()
    time.sleep(max(0.0, 30.0 - (now % 30.0)) + 1.0)


def _fetch_discovery(url: str, timeout: float) -> dict[str, Any]:
    try:
        response = requests.get(
            url + "/.well-known/openid-configuration",
            headers={"Accept": "application/json"},
            timeout=timeout,
        )
    except requests.RequestException as exc:
        raise AssertionError("real auth discovery request failed: %s" % exc) from exc
    if response.status_code != 200:
        raise AssertionError(
            "real auth discovery returned HTTP %d" % response.status_code
        )
    try:
        data = response.json()
    except ValueError as exc:
        raise AssertionError("real auth discovery is not JSON") from exc
    if not isinstance(data, dict):
        raise AssertionError("real auth discovery is not a JSON object")
    return data


class RealServerHelperTests(unittest.TestCase):
    """Hermetic checks for the opt-in contract test helpers themselves."""

    def test_totp_matches_rfc6238_sha1_vectors(self) -> None:
        # Base32 of the RFC 6238 SHA1 test key "12345678901234567890".
        secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        self.assertEqual(_totp(secret, at=59), "287082")
        self.assertEqual(_totp(secret, at=1111111109), "081804")
        self.assertEqual(_totp(secret, at=1234567890), "005924")
        # The auth server compares the same 6-digit SHA1/30s code.
        self.assertRegex(_totp(secret), r"^\d{6}$")

    def test_build_config_derives_redirect_and_require_mfa(self) -> None:
        discovery = {"issuer": "https://auth.example/id"}
        env = {
            ENV_URL: "https://auth.example/id",
            ENV_CLIENT_ID: "13",
            ENV_CLIENT_SECRET: "secret-value",
            ENV_REDIRECT_URI: "https://app.example/id/oauth-callback",
            ENV_USERNAME: "user",
            ENV_PASSWORD: "pw",
        }
        config = _RealServerFlow._build_config(
            env, discovery, require_mfa=True, timeout=12.0
        )
        self.assertEqual(config["server"]["url"], "https://auth.example/id")
        self.assertEqual(config["server"]["issuer"], "https://auth.example/id")
        self.assertEqual(config["client"]["id"], 13)
        self.assertEqual(config["client"]["url"], "https://app.example/id")
        self.assertEqual(config["client"]["callback_path"], "/oauth-callback")
        self.assertEqual(
            config["client"]["url"] + config["client"]["callback_path"],
            "https://app.example/id/oauth-callback",
        )
        self.assertTrue(config["client"]["require_mfa"])
        self.assertEqual(config["server"]["timeout_seconds"], 12.0)

    def test_build_config_rejects_unusable_redirect_uri(self) -> None:
        discovery = {"issuer": "https://auth.example"}
        base = {
            ENV_URL: "https://auth.example",
            ENV_CLIENT_ID: "13",
            ENV_CLIENT_SECRET: "secret-value",
            ENV_USERNAME: "user",
            ENV_PASSWORD: "pw",
        }
        for redirect_uri in (
            "https://app.example/oauth-callback?x=1",
            "not-a-url",
            "/relative/callback",
        ):
            with self.assertRaises(unittest.SkipTest, msg=redirect_uri):
                _RealServerFlow._build_config(
                    {**base, ENV_REDIRECT_URI: redirect_uri},
                    discovery,
                    require_mfa=False,
                    timeout=10.0,
                )

    def test_missing_env_skip_message_names_variables_only(self) -> None:
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(unittest.SkipTest) as ctx:
                _RealServerFlow._require_login_env()
        message = str(ctx.exception)
        self.assertIn(ENV_URL, message)
        self.assertIn(ENV_CLIENT_SECRET, message)
        self.assertNotIn("secret-value", message)


class RealServerDiscoveryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.url = _env(ENV_URL).rstrip("/")
        if not cls.url:
            raise _SkipContractTest(
                "%s is not set; real-server contract tests are opt-in" % ENV_URL
            )
        cls.timeout = _timeout()
        cls.discovery = _fetch_discovery(cls.url, cls.timeout)

    def test_issuer_matches_configured_base(self) -> None:
        issuer = self.discovery.get("issuer")
        self.assertIsInstance(issuer, str)
        self.assertTrue(issuer)
        parsed = urlparse(issuer)
        self.assertIn(parsed.scheme, ("http", "https"))
        self.assertTrue(parsed.netloc)
        expected = _env(ENV_ISSUER) or self.url
        self.assertEqual(issuer.rstrip("/"), expected.rstrip("/"))

    def test_discovery_endpoints_and_capabilities(self) -> None:
        issuer = self.discovery["issuer"].rstrip("/")
        for field, suffix in (
            ("authorization_endpoint", "/oidc/authorize"),
            ("token_endpoint", "/oidc/token"),
            ("userinfo_endpoint", "/oidc/userinfo"),
            ("jwks_uri", "/.well-known/jwks"),
        ):
            endpoint = self.discovery.get(field)
            self.assertIsInstance(endpoint, str, field)
            self.assertTrue(
                endpoint.startswith(issuer + "/"),
                "%s must live under the issuer" % field,
            )
            self.assertTrue(urlparse(endpoint).path.endswith(suffix), field)

        self.assertIn("code", self.discovery.get("response_types_supported", []))
        grants = self.discovery.get("grant_types_supported", [])
        self.assertIn("authorization_code", grants)
        self.assertIn("refresh_token", grants)
        self.assertIn("S256", self.discovery.get("code_challenge_methods_supported", []))
        self.assertIn(
            "client_secret_post",
            self.discovery.get("token_endpoint_auth_methods_supported", []),
        )
        scopes = self.discovery.get("scopes_supported", [])
        for scope in ("openid", "profile", "email"):
            self.assertIn(scope, scopes)
        self.assertIn(MFA_ACR, self.discovery.get("acr_values_supported", []))
        claims = self.discovery.get("claims_supported", [])
        self.assertIn("acr", claims)
        self.assertIn("amr", claims)

    def test_jwks_exposes_public_rs256_signing_keys(self) -> None:
        response = requests.get(self.discovery["jwks_uri"], timeout=self.timeout)
        self.assertEqual(response.status_code, 200)
        data = response.json()
        keys = data.get("keys") if isinstance(data, dict) else None
        self.assertIsInstance(keys, list)
        self.assertTrue(keys, "JWKS must contain at least one key")
        rsa_signing = 0
        for key in keys:
            self.assertIsInstance(key, dict)
            # The public endpoint must never publish private RSA components.
            for private_field in ("d", "p", "q", "dp", "dq", "qi"):
                self.assertNotIn(private_field, key)
            if key.get("kty") == "RSA" and key.get("use", "sig") == "sig":
                if key.get("alg") in (None, "RS256"):
                    rsa_signing += 1
        self.assertGreaterEqual(rsa_signing, 1)


@dataclass
class _RealFlow:
    app: Flask
    client: Any
    browser: requests.Session
    authorize_url: str
    callback_url: str
    callback_response: Any
    login_payload: dict[str, Any]
    has_mfa: bool


class _RealServerFlow:
    """Shared helpers for the env-gated login contract tests."""

    @classmethod
    def _require_login_env(cls) -> dict[str, str]:
        required = {
            ENV_URL: _env(ENV_URL).rstrip("/"),
            ENV_CLIENT_ID: _env(ENV_CLIENT_ID),
            ENV_CLIENT_SECRET: _env_raw(ENV_CLIENT_SECRET),
            ENV_REDIRECT_URI: _env(ENV_REDIRECT_URI),
            ENV_USERNAME: _env(ENV_USERNAME),
            ENV_PASSWORD: _env_raw(ENV_PASSWORD),
        }
        missing = [name for name, value in required.items() if not value]
        if missing:
            raise _SkipContractTest(
                "real login contract tests require: %s (missing: %s)"
                % (", ".join(required), ", ".join(missing))
            )
        return required

    @staticmethod
    def _build_config(env: dict[str, str], discovery: dict[str, Any],
                      *, require_mfa: bool, timeout: float) -> dict[str, Any]:
        redirect_uri = env[ENV_REDIRECT_URI]
        parsed = urlparse(redirect_uri)
        if parsed.scheme not in ("http", "https") or not parsed.netloc or parsed.query:
            raise _SkipContractTest("AUTH_CONNECT_REAL_REDIRECT_URI must be a plain http(s) URL")
        path = parsed.path or "/"
        if path != "/" and "/" in path.rstrip("/"):
            base_path, last = path.rstrip("/").rsplit("/", 1)
            client_url = "%s://%s%s" % (parsed.scheme, parsed.netloc, base_path)
            callback_path = "/" + last
        else:
            client_url = "%s://%s" % (parsed.scheme, parsed.netloc)
            callback_path = path
        if client_url.rstrip("/") + callback_path != redirect_uri.rstrip("/"):
            raise _SkipContractTest(
                "cannot derive client.url/callback_path from AUTH_CONNECT_REAL_REDIRECT_URI"
            )
        try:
            client_id = int(env[ENV_CLIENT_ID])
        except ValueError as exc:
            raise _SkipContractTest("AUTH_CONNECT_REAL_CLIENT_ID must be an integer") from exc
        return {
            "enabled": True,
            "resolve_real_ip": False,
            "whitelist": [],
            "server": {
                "url": env[ENV_URL],
                "issuer": discovery["issuer"],
                "timeout_seconds": timeout,
            },
            "client": {
                "id": client_id,
                "secret": env[ENV_CLIENT_SECRET],
                "url": client_url,
                "callback_path": callback_path,
                "scope": DEFAULT_SCOPE,
                "pkce": True,
                "require_mfa": require_mfa,
                "acr_values": [],
                "refresh_leeway_seconds": 30,
                "refresh_cache_seconds": 30,
                "pending_ttl_seconds": 600,
            },
        }

    @staticmethod
    def _write_config(config: dict[str, Any], tmpdir: Path, name: str) -> Path:
        path = tmpdir / name
        path.write_text(json.dumps(config), encoding="utf-8")
        path.chmod(0o600)
        return path

    @staticmethod
    def _make_app(config_path: Path) -> Flask:
        app = Flask(__name__)
        app.secret_key = REAL_FLASK_SECRET

        @app.route("/protected")
        @oauth.requires_login
        def protected():
            user = oauth.get_user()
            return jsonify(
                user=user.to_dict() if user is not None else None,
                uid=oauth.get_uid(),
                acr=oauth.get_acr(),
                amr=oauth.get_amr(),
            )

        @app.route("/admin")
        @oauth.requires_admin
        def admin():
            return jsonify(ok=True, uid=oauth.get_uid())

        oauth.init_app(app, config_file=str(config_path))
        return app

    @staticmethod
    def _submit_totp(browser: requests.Session, url: str, endpoint: str,
                     *, field: str, timeout: float,
                     extra: dict[str, Any] | None = None) -> requests.Response:
        secret = _env(ENV_TOTP_SECRET)
        if not secret:
            raise _SkipContractTest(
                "the test account has MFA; set AUTH_CONNECT_REAL_TOTP_SECRET to run login tests"
            )
        body: dict[str, Any] = dict(extra or {})
        response: requests.Response | None = None
        for attempt in range(2):
            payload = dict(body)
            payload[field] = _totp(secret)
            response = browser.post(
                url + endpoint, json=payload, timeout=timeout
            )
            if response.status_code == 200:
                return response
            if attempt == 0 and response.status_code == 400:
                # M3: the prior code/step was already consumed; wait and retry
                # once with the next step's code.
                _wait_next_totp_step()
                continue
            return response
        assert response is not None
        return response

    @classmethod
    def _browser_login(cls, browser: requests.Session, url: str,
                       timeout: float) -> tuple[dict[str, Any], bool]:
        response = browser.post(
            url + "/api/account/login",
            json={
                "name_or_email": _env(ENV_USERNAME),
                "password": _env_raw(ENV_PASSWORD),
                "remember": False,
            },
            timeout=timeout,
        )
        if response.status_code == 400:
            try:
                payload = response.json()
            except ValueError:
                payload = {}
            if payload.get("captcha_required") or payload.get("code") == "captcha_required":
                raise _SkipContractTest(
                    "auth server requires CAPTCHA for this account/IP; use a clean "
                    "test account or solve the CAPTCHA before running contract tests"
                )
            raise AssertionError(
                "real login failed with HTTP 400: msg=%r code=%r"
                % (payload.get("msg"), payload.get("code"))
            )
        if response.status_code != 200:
            raise AssertionError("real login failed with HTTP %d" % response.status_code)
        payload = response.json()
        if payload.get("mfa_reenroll_required"):
            raise _SkipContractTest(
                "test account has mfa_reenroll_required; use a normal account"
            )
        if payload.get("restricted_scope"):
            raise _SkipContractTest(
                "test account has a restricted session; use a normal account"
            )
        has_mfa = bool(payload.get("is_two_factor_enabled"))
        if has_mfa:
            totp_response = cls._submit_totp(
                browser, url, "/api/account/two-factor/login",
                field="token", timeout=timeout, extra={"remember": False},
            )
            if totp_response.status_code != 200:
                raise AssertionError(
                    "real TOTP login failed with HTTP %d" % totp_response.status_code
                )
            payload = totp_response.json()
        return payload, has_mfa

    @classmethod
    def _perform_login(cls, config: dict[str, Any], config_path: Path,
                       url: str, browser: requests.Session,
                       timeout: float) -> _RealFlow:
        app = cls._make_app(config_path)
        client = app.test_client()
        login_response = client.get("/protected")
        if login_response.status_code != 302:
            raise AssertionError(
                "SDK did not redirect to authorize: HTTP %d" % login_response.status_code
            )
        authorize_url = login_response.headers["Location"]
        authorize_params = s.query_dict(authorize_url)
        acr_values = authorize_params.get("acr_values", "")
        if config["client"]["require_mfa"] and MFA_ACR not in acr_values.split():
            raise AssertionError("require_mfa did not send the REFEDS acr_values")

        login_payload: dict[str, Any] = {}
        has_mfa = False
        auth_response = browser.get(authorize_url, allow_redirects=False, timeout=timeout)
        location_path = urlparse(auth_response.headers.get("Location", "")).path
        if auth_response.status_code == 302 and "/account/login" in location_path:
            login_payload, has_mfa = cls._browser_login(browser, url, timeout)
            auth_response = browser.get(
                authorize_url, allow_redirects=False, timeout=timeout
            )
            location_path = urlparse(auth_response.headers.get("Location", "")).path
        if auth_response.status_code == 302 and "/mfa/step-up" in location_path:
            step_up = cls._submit_totp(
                browser, url, "/api/account/mfa/verify", field="code", timeout=timeout
            )
            if step_up.status_code != 200:
                raise AssertionError(
                    "real MFA step-up failed with HTTP %d" % step_up.status_code
                )
            auth_response = browser.get(
                authorize_url, allow_redirects=False, timeout=timeout
            )
        if auth_response.status_code != 302:
            raise AssertionError(
                "authorize did not redirect: HTTP %d" % auth_response.status_code
            )
        callback_url = auth_response.headers["Location"]
        parsed_callback = urlparse(callback_url)
        pending = s.read_session(app, client).get(constants.SESSION_PENDING_KEY)
        if not isinstance(pending, dict):
            raise AssertionError("SDK session has no pending login state")
        callback_query = s.query_dict(callback_url)
        if callback_query.get("state") != pending.get("state"):
            raise AssertionError("authorize callback did not echo the SDK state")
        callback_path = parsed_callback.path + (
            "?" + parsed_callback.query if parsed_callback.query else ""
        )
        callback_response = client.get(
            callback_path, headers={"Accept": "application/json"}
        )
        return _RealFlow(
            app=app,
            client=client,
            browser=browser,
            authorize_url=authorize_url,
            callback_url=callback_url,
            callback_response=callback_response,
            login_payload=login_payload,
            has_mfa=has_mfa,
        )


class RealServerLoginContractTests(_RealServerFlow, unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        env = cls._require_login_env()
        cls.url = env[ENV_URL]
        cls.timeout = _timeout()
        cls.discovery = _fetch_discovery(cls.url, cls.timeout)
        cls.tmpdir_holder = tempfile.TemporaryDirectory(prefix="auth_connect_real_")
        cls.tmpdir = Path(cls.tmpdir_holder.name)
        cls.browser = requests.Session()
        try:
            cls.config = cls._build_config(
                env, cls.discovery, require_mfa=False, timeout=cls.timeout
            )
            cls.config_path = cls._write_config(
                cls.config, cls.tmpdir, "oauth.config.json"
            )
            cls.flow = cls._perform_login(
                cls.config, cls.config_path, cls.url, cls.browser, cls.timeout
            )
        except BaseException:
            cls.browser.close()
            cls.tmpdir_holder.cleanup()
            raise

    @classmethod
    def tearDownClass(cls) -> None:
        browser = getattr(cls, "browser", None)
        if browser is not None:
            browser.close()
        tmpdir_holder = getattr(cls, "tmpdir_holder", None)
        if tmpdir_holder is not None:
            tmpdir_holder.cleanup()

    def test_login_session_account_me_bearer_and_subject(self) -> None:
        flow = self.flow
        self.assertEqual(
            flow.callback_response.status_code, 302,
            "real login callback failed: %s" % flow.callback_response.get_data(as_text=True)[:200],
        )
        protected = flow.client.get("/protected")
        self.assertEqual(protected.status_code, 200)
        payload = protected.get_json()
        user = payload["user"]
        self.assertIsInstance(user, dict)
        self.assertEqual(payload["uid"], user["id"])
        self.assertEqual(user["id"], flow.login_payload.get("id"))
        self.assertEqual(user["email"], flow.login_payload.get("email"))
        self.assertIsInstance(user["groups"], list)

        session_data = s.read_session(flow.app, flow.client)
        access_token = session_data[constants.SESSION_ACCESS_TOKEN_KEY]
        self.assertTrue(session_data[constants.SESSION_REFRESH_TOKEN_KEY])
        self.assertTrue(session_data[constants.SESSION_TOKEN_EXPIRES_AT_KEY])

        # Real /api/account/me accepts the Bearer token and returns groups.
        bearer_response = requests.get(
            self.url + "/api/account/me",
            headers={"Authorization": "Bearer " + access_token},
            timeout=self.timeout,
        )
        self.assertEqual(bearer_response.status_code, 200)
        bearer_user = bearer_response.json()
        self.assertEqual(bearer_user["id"], user["id"])
        self.assertEqual(
            [g["name"] for g in bearer_user["groups"]],
            [g["name"] for g in user["groups"]],
        )

        # DS-03 contract: the same token in the query string is not accepted.
        query_only = requests.get(
            self.url + "/api/account/me",
            params={"oauth_token": access_token},
            timeout=self.timeout,
        )
        self.assertIn(query_only.status_code, (401, 403))
        self.assertNotEqual(query_only.status_code, 200)

        invalid_bearer = requests.get(
            self.url + "/api/account/me",
            headers={"Authorization": "Bearer invalid-token-for-contract-test"},
            timeout=self.timeout,
        )
        self.assertIn(invalid_bearer.status_code, (401, 403))

    def test_id_token_acr_amr_truthfulness(self) -> None:
        payload = self.flow.client.get("/protected").get_json()
        if self.flow.has_mfa:
            self.assertEqual(payload["acr"], MFA_ACR)
            self.assertIn("otp", payload["amr"])
        else:
            # MFA must never be fabricated for a password-only account.
            self.assertIsNone(payload["acr"])
            self.assertNotIn("otp", payload["amr"])

    def test_refresh_against_real_server_rotates_tokens(self) -> None:
        flow = self.flow
        before = s.read_session(flow.app, flow.client)
        old_access = before[constants.SESSION_ACCESS_TOKEN_KEY]
        old_refresh = before[constants.SESSION_REFRESH_TOKEN_KEY]
        s.force_token_expiry(flow.app, flow.client)

        response = flow.client.get("/protected")
        self.assertEqual(response.status_code, 200)
        after = s.read_session(flow.app, flow.client)
        self.assertEqual(after[constants.SESSION_UID_KEY], before[constants.SESSION_UID_KEY])
        self.assertNotEqual(after[constants.SESSION_ACCESS_TOKEN_KEY], old_access)
        self.assertNotEqual(after[constants.SESSION_REFRESH_TOKEN_KEY], old_refresh)

        # The rotated access token works against the real profile API.
        bearer_response = requests.get(
            self.url + "/api/account/me",
            headers={"Authorization": "Bearer " + after[constants.SESSION_ACCESS_TOKEN_KEY]},
            timeout=self.timeout,
        )
        self.assertEqual(bearer_response.status_code, 200)

    def test_require_mfa_contract(self) -> None:
        env = self._require_login_env()
        strict_config = self._build_config(
            env, self.discovery, require_mfa=True, timeout=self.timeout
        )
        strict_path = self._write_config(
            strict_config, self.tmpdir, "oauth.require-mfa.config.json"
        )
        flow = self._perform_login(
            strict_config, strict_path, self.url, self.browser, self.timeout
        )

        if self.flow.has_mfa:
            self.assertEqual(
                flow.callback_response.status_code, 302,
                "require_mfa login failed for an MFA account: %s"
                % flow.callback_response.get_data(as_text=True)[:200],
            )
            protected = flow.client.get("/protected")
            self.assertEqual(protected.status_code, 200)
            payload = protected.get_json()
            self.assertEqual(payload["acr"], MFA_ACR)
            self.assertIn("otp", payload["amr"])
        else:
            # A password-only account cannot satisfy require_mfa: the server
            # redirects the error and the SDK fails closed without a session.
            self.assertIn(
                "error=unmet_authentication_requirements", flow.callback_url
            )
            self.assertEqual(flow.callback_response.status_code, 403)
            payload = flow.callback_response.get_json()
            self.assertEqual(payload["code"], "unmet_authentication_requirements")
            data = s.read_session(flow.app, flow.client)
            self.assertNotIn(constants.SESSION_UID_KEY, data)
            self.assertNotIn(constants.SESSION_ACCESS_TOKEN_KEY, data)


if __name__ == "__main__":
    unittest.main()
