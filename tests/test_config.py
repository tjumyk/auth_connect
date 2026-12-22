"""Configuration validation, fail-fast checks, and O2-A client isolation tests."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import _support as s
from auth_connect import oauth
from auth_connect.core import constants
from auth_connect.core.config import load_oauth_config, normalize_oauth_config
from auth_connect.core.exceptions import OAuthConfigError


def minimal_config() -> dict:
    return {
        "server": {"url": "https://auth.example"},
        "client": {
            "id": 7,
            "secret": "s3cret",
            "url": "https://app.example",
            "callback_path": "/oauth-callback",
        },
    }


class ConfigNormalizationTests(unittest.TestCase):
    def test_defaults_are_applied(self) -> None:
        config = normalize_oauth_config(minimal_config())
        self.assertTrue(config["enabled"])
        self.assertFalse(config["resolve_real_ip"])
        self.assertEqual(config["whitelist"], [])
        self.assertEqual(config["server"]["issuer"], "https://auth.example")
        self.assertEqual(config["server"]["authorize_endpoint"], "/oidc/authorize")
        self.assertEqual(config["server"]["token_endpoint"], "/oidc/token")
        self.assertEqual(config["server"]["profile_api"], "/api/account/me")
        self.assertEqual(config["server"]["jwks_uri"], "/.well-known/jwks")
        self.assertEqual(config["server"]["timeout_seconds"], 10.0)
        self.assertEqual(config["client"]["scope"], "openid profile email")
        self.assertTrue(config["client"]["pkce"])
        self.assertFalse(config["client"]["require_mfa"])
        self.assertEqual(config["client"]["acr_values"], [])
        self.assertEqual(config["client"]["refresh_leeway_seconds"], 30.0)
        self.assertEqual(config["client"]["refresh_cache_seconds"], 30.0)
        self.assertEqual(config["client"]["pending_ttl_seconds"], 600.0)

    def test_urls_are_normalized_and_scheme_restricted(self) -> None:
        config = normalize_oauth_config({
            "server": {"url": "https://auth.example/base/"},
            "client": {
                "id": "9",
                "secret": "x",
                "url": "http://app.example:3000/",
                "callback_path": "/cb",
            },
        })
        self.assertEqual(config["server"]["url"], "https://auth.example/base")
        self.assertEqual(config["server"]["issuer"], "https://auth.example/base")
        self.assertEqual(config["client"]["id"], 9)
        self.assertEqual(config["client"]["url"], "http://app.example:3000")

        for bad_url in (
            "javascript:alert(1)",
            "ftp://auth.example",
            "auth.example",
            "https://auth.example/?x=1",
            "https://auth.example/#frag",
            "",
        ):
            raw = minimal_config()
            raw["server"]["url"] = bad_url
            with self.assertRaises(OAuthConfigError, msg=bad_url):
                normalize_oauth_config(raw)

    def test_callback_path_must_be_plain_absolute_path(self) -> None:
        for bad in ("https://evil.example/cb", "//evil.example/cb", "cb", "/cb?x=1", "/cb#f", "/cb x"):
            raw = minimal_config()
            raw["client"]["callback_path"] = bad
            with self.assertRaises(OAuthConfigError, msg=bad):
                normalize_oauth_config(raw)

    def test_secret_is_required_and_non_empty(self) -> None:
        raw = minimal_config()
        del raw["client"]["secret"]
        with self.assertRaises(OAuthConfigError):
            normalize_oauth_config(raw)
        raw = minimal_config()
        raw["client"]["secret"] = ""
        with self.assertRaises(OAuthConfigError) as ctx:
            normalize_oauth_config(raw)
        self.assertIn("client.secret", str(ctx.exception))
        raw = minimal_config()
        raw["client"]["secret"] = 12345
        with self.assertRaises(OAuthConfigError):
            normalize_oauth_config(raw)

    def test_client_id_and_scope_validation(self) -> None:
        for bad_id in (0, -1, True, "abc", None):
            raw = minimal_config()
            raw["client"]["id"] = bad_id
            with self.assertRaises(OAuthConfigError, msg=repr(bad_id)):
                normalize_oauth_config(raw)
        raw = minimal_config()
        raw["client"]["scope"] = "profile email"
        with self.assertRaises(OAuthConfigError):
            normalize_oauth_config(raw)

    def test_boolean_and_number_types(self) -> None:
        raw = minimal_config()
        raw["client"]["pkce"] = "yes"
        with self.assertRaises(OAuthConfigError):
            normalize_oauth_config(raw)
        raw = minimal_config()
        raw["client"]["require_mfa"] = 1
        with self.assertRaises(OAuthConfigError):
            normalize_oauth_config(raw)
        raw = minimal_config()
        raw["client"]["refresh_leeway_seconds"] = -1
        with self.assertRaises(OAuthConfigError):
            normalize_oauth_config(raw)
        raw = minimal_config()
        raw["server"]["timeout_seconds"] = 0
        with self.assertRaises(OAuthConfigError):
            normalize_oauth_config(raw)

    def test_acr_values_normalized_and_require_mfa_extends_them(self) -> None:
        raw = minimal_config()
        raw["client"]["acr_values"] = "urn:one  urn:two urn:one"
        config = normalize_oauth_config(raw)
        self.assertEqual(config["client"]["acr_values"], ["urn:one", "urn:two"])

        raw = minimal_config()
        raw["client"]["require_mfa"] = True
        config = normalize_oauth_config(raw)
        self.assertEqual(config["client"]["acr_values"], [constants.MFA_ACR])

        raw = minimal_config()
        raw["client"]["require_mfa"] = True
        raw["client"]["acr_values"] = ["urn:one"]
        config = normalize_oauth_config(raw)
        self.assertEqual(config["client"]["acr_values"], ["urn:one", constants.MFA_ACR])

        raw = minimal_config()
        raw["client"]["acr_values"] = ["bad value"]
        with self.assertRaises(OAuthConfigError):
            normalize_oauth_config(raw)

    def test_legacy_v1_keys_fail_fast(self) -> None:
        old_server = {
            "url": "https://auth.example",
            "connect_page": "/oauth/connect",
            "token_api": "/api/oauth/token",
            "profile_api": "/api/account/me",
            "admin_users_api": "/api/admin/users",
            "admin_user_by_name_api": "/api/admin/user-by-name",
            "admin_groups_api": "/api/admin/groups",
            "profile_page": "/settings/profile",
            "admin_user_page": "/admin/account/users/u/{uid}",
            "admin_group_page": "/admin/account/groups/g/{gid}",
        }
        old_client = {
            "id": 2,
            "secret": "old-shared-secret",
            "url": "https://app.example",
            "callback_path": "/oauth-callback",
            "profile_path": "/account/profile",
            "admin_user_path": "/admin/users/<int:uid>",
            "admin_group_path": "/admin/groups/<int:gid>",
        }
        for raw in (
            {"server": old_server, "client": old_client},
            {
                "server": {"url": "https://auth.example"},
                "client": {**minimal_config()["client"], "profile_path": "/account/profile"},
            },
        ):
            with self.assertRaises(OAuthConfigError) as ctx:
                normalize_oauth_config(raw)
            message = str(ctx.exception)
            self.assertIn("legacy auth_connect v1", message)
            self.assertIn("OIDC", message)

    def test_unknown_keys_rejected(self) -> None:
        raw = minimal_config()
        raw["server"]["typo"] = 1
        with self.assertRaises(OAuthConfigError) as ctx:
            normalize_oauth_config(raw)
        self.assertIn("typo", str(ctx.exception))

        raw = minimal_config()
        raw["client"]["require_mfa_typo"] = True
        with self.assertRaises(OAuthConfigError):
            normalize_oauth_config(raw)

        raw = minimal_config()
        raw["unexpected"] = True
        with self.assertRaises(OAuthConfigError):
            normalize_oauth_config(raw)

    def test_load_config_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "missing.json"
            with self.assertRaises(OAuthConfigError):
                load_oauth_config(missing)
            broken = Path(tmp) / "broken.json"
            broken.write_text("{not json", encoding="utf-8")
            with self.assertRaises(OAuthConfigError):
                load_oauth_config(broken)

    def test_init_app_fails_fast_without_secret(self) -> None:
        from flask import Flask

        app = Flask(__name__)
        app.secret_key = "x"
        raw = minimal_config()
        del raw["client"]["secret"]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "oauth.config.json"
            path.write_text(json.dumps(raw), encoding="utf-8")
            with self.assertRaises(OAuthConfigError):
                oauth.init_app(app, config_file=str(path))
        self.assertNotIn(constants.RUNTIME_EXTENSION_KEY, app.extensions)


class O2AClientIsolationTests(unittest.TestCase):
    """O2-A: each downstream uses its own client_id and a rotated secret."""

    def setUp(self) -> None:
        self.mock = s.start_mock_server(
            clients=[
                {
                    "id": 202,
                    "secret": "rotated-client-secret",
                    "redirect_url": s.CALLBACK_URL,
                }
            ],
            config=s.mock_server.MockOAuthConfig(client_id=202, client_secret="rotated-client-secret"),
        )
        self.mock_url = self.mock.url

    def tearDown(self) -> None:
        self.mock.stop()

    def test_independent_client_id_and_new_secret_work(self) -> None:
        client_app = s.make_client_app(
            self.mock_url,
            client={"id": 202, "secret": "rotated-client-secret"},
        )
        try:
            client = client_app.app.test_client()
            result = s.login(client, self.mock_url, user_id=1)
            self.assertEqual(result.callback_response.status_code, 302)
            self.assertEqual(client.get("/protected").status_code, 200)
            token_entry = s.token_requests(self.mock.state, "authorization_code")[-1]
            self.assertEqual(token_entry["query"], "")
            self.assertIn("client_secret", token_entry["form_keys"])
        finally:
            client_app.cleanup()

    def test_wrong_or_old_secret_fails_at_token_endpoint(self) -> None:
        client_app = s.make_client_app(
            self.mock_url,
            client={"id": 202, "secret": "old-shared-secret"},
        )
        try:
            client = client_app.app.test_client()
            _, authorize_url, _ = s.begin_login(client)
            authorize_response = s.authorize_at_mock(authorize_url, user_id=1)
            callback_url = authorize_response.headers["Location"]
            response = client.get(
                s.callback_path_from(callback_url), headers={"Accept": "application/json"}
            )
            self.assertEqual(response.status_code, 502)
            data = s.read_session(client_app.app, client)
            self.assertNotIn(constants.SESSION_UID_KEY, data)
        finally:
            client_app.cleanup()

    def test_issuer_mismatch_rejects_id_token(self) -> None:
        client_app = s.make_client_app(
            self.mock_url,
            server={"issuer": "http://wrong-issuer.example"},
            client={"id": 202, "secret": "rotated-client-secret"},
        )
        try:
            client = client_app.app.test_client()
            _, authorize_url, _ = s.begin_login(client)
            authorize_response = s.authorize_at_mock(authorize_url, user_id=1)
            callback_url = authorize_response.headers["Location"]
            response = client.get(
                s.callback_path_from(callback_url), headers={"Accept": "application/json"}
            )
            self.assertEqual(response.status_code, 400)
            data = s.read_session(client_app.app, client)
            self.assertNotIn(constants.SESSION_UID_KEY, data)
        finally:
            client_app.cleanup()

    def test_unreachable_jwks_fails_closed(self) -> None:
        client_app = s.make_client_app(
            self.mock_url,
            server={"jwks_uri": "/does-not-exist"},
            client={"id": 202, "secret": "rotated-client-secret"},
        )
        try:
            client = client_app.app.test_client()
            _, authorize_url, _ = s.begin_login(client)
            authorize_response = s.authorize_at_mock(authorize_url, user_id=1)
            callback_url = authorize_response.headers["Location"]
            response = client.get(
                s.callback_path_from(callback_url), headers={"Accept": "application/json"}
            )
            self.assertEqual(response.status_code, 502)
            data = s.read_session(client_app.app, client)
            self.assertNotIn(constants.SESSION_UID_KEY, data)
        finally:
            client_app.cleanup()


if __name__ == "__main__":
    unittest.main()
