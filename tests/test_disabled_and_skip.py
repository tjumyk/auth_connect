"""D-3 (is_oauth_skipped) and D-4/S-4 (minimal disabled config / missing_config)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from flask import Flask, jsonify

import _support as s
from auth_connect import oauth
from auth_connect.core import constants
from auth_connect.core.config import load_oauth_config, normalize_oauth_config
from auth_connect.core.exceptions import OAuthConfigError, OAuthConfigMissingError


def _minimal_disabled() -> dict:
    return {"enabled": False}


class MinimalDisabledConfigTests(unittest.TestCase):
    def test_minimal_disabled_config_is_valid(self) -> None:
        config = normalize_oauth_config(_minimal_disabled())
        self.assertFalse(config["enabled"])
        self.assertEqual(config["whitelist"], [])
        self.assertFalse(config["resolve_real_ip"])
        self.assertIsNone(config["server"])
        self.assertIsNone(config["client"])

    def test_minimal_disabled_config_allows_whitelist_and_real_ip(self) -> None:
        config = normalize_oauth_config({
            "enabled": False,
            "whitelist": ["10.0.0.1"],
            "resolve_real_ip": True,
        })
        self.assertFalse(config["enabled"])
        self.assertEqual(config["whitelist"], ["10.0.0.1"])
        self.assertTrue(config["resolve_real_ip"])
        self.assertIsNone(config["server"])
        self.assertIsNone(config["client"])

    def test_disabled_config_with_full_sections_is_still_validated(self) -> None:
        raw = s.build_config("https://auth.example")
        raw["enabled"] = False
        config = normalize_oauth_config(raw)
        self.assertFalse(config["enabled"])
        self.assertEqual(config["server"]["url"], "https://auth.example")
        self.assertEqual(config["client"]["id"], s.CLIENT_ID)

        # If the caller supplies full sections they must be valid; a disabled
        # flag must not hide a missing secret or retired v1 keys.
        bad = s.build_config("https://auth.example")
        bad["enabled"] = False
        del bad["client"]["secret"]
        with self.assertRaises(OAuthConfigError):
            normalize_oauth_config(bad)

        legacy = s.build_config("https://auth.example")
        legacy["enabled"] = False
        legacy["server"]["connect_page"] = "/oauth/connect"
        with self.assertRaises(OAuthConfigError) as ctx:
            normalize_oauth_config(legacy)
        self.assertIn("legacy auth_connect v1", str(ctx.exception))

    def test_partial_disabled_sections_rejected(self) -> None:
        raw = s.build_config("https://auth.example")
        raw["enabled"] = False
        del raw["client"]
        with self.assertRaises(OAuthConfigError) as ctx:
            normalize_oauth_config(raw)
        self.assertIn("omit both", str(ctx.exception))

    def test_unknown_root_key_rejected_even_when_disabled(self) -> None:
        with self.assertRaises(OAuthConfigError):
            normalize_oauth_config({"enabled": False, "unknown": True})

    def test_enabled_true_still_requires_full_config(self) -> None:
        with self.assertRaises(OAuthConfigError):
            normalize_oauth_config({"enabled": True})
        with self.assertRaises(OAuthConfigError):
            normalize_oauth_config({"server": {"url": "https://auth.example"}})


class DisabledRuntimeTests(unittest.TestCase):
    mock: s.MockServer

    @classmethod
    def setUpClass(cls) -> None:
        cls.mock = s.start_mock_server()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.mock.stop()

    def test_minimal_disabled_runtime_skips_oauth(self) -> None:
        client_app = s.make_client_app(raw_config=_minimal_disabled())
        try:
            app = client_app.app
            self.assertFalse(app.config[constants.CONFIG_KEY]["enabled"])
            runtime = app.extensions[constants.RUNTIME_EXTENSION_KEY]
            self.assertIsNone(runtime.verifier)
            rules = {rule.rule for rule in app.url_map.iter_rules()}
            self.assertNotIn("/oauth-callback", rules)

            client = app.test_client()
            protected = client.get("/protected")
            self.assertEqual(protected.status_code, 200)
            payload = protected.get_json()
            self.assertIsNone(payload["user"])
            self.assertIsNone(payload["uid"])
            self.assertEqual(client.get("/admin").status_code, 401)
            self.assertEqual(client.get("/oauth-callback").status_code, 404)

            skip = client.get("/skip-status").get_json()
            self.assertTrue(skip["skipped"])
            self.assertTrue(skip["alias"])
            self.assertTrue(skip["alias_is_same"])
        finally:
            client_app.cleanup()

    def test_disabled_full_config_has_no_callback_or_verifier(self) -> None:
        client_app = s.make_client_app(self.mock.url, enabled=False)
        try:
            app = client_app.app
            runtime = app.extensions[constants.RUNTIME_EXTENSION_KEY]
            self.assertIsNone(runtime.verifier)
            rules = {rule.rule for rule in app.url_map.iter_rules()}
            self.assertNotIn("/oauth-callback", rules)
            client = app.test_client()
            self.assertTrue(client.get("/skip-status").get_json()["skipped"])
            self.assertEqual(client.get("/protected").status_code, 200)
        finally:
            client_app.cleanup()

    def test_missing_config_default_is_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "does-not-exist.json"
            with self.assertRaises(OAuthConfigMissingError):
                load_oauth_config(missing)
            with self.assertRaises(OAuthConfigError):
                s.make_client_app(self.mock.url, write_config=False)

            app = Flask(__name__)
            app.secret_key = s.CLIENT_APP_SECRET
            with self.assertRaises(OAuthConfigError):
                oauth.init_app(app, config_file=str(missing), missing_config="fail")
            self.assertNotIn(constants.RUNTIME_EXTENSION_KEY, app.extensions)

    def test_missing_config_disabled_starts_and_warns(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "does-not-exist.json"
            app = Flask(__name__)
            app.secret_key = s.CLIENT_APP_SECRET

            @app.route("/protected")
            @oauth.requires_login
            def protected():
                return jsonify(user=oauth.get_user(), skipped=oauth.is_oauth_skipped())

            with self.assertLogs(app.logger, level="WARNING") as captured:
                oauth.init_app(
                    app, config_file=str(missing), missing_config="disabled"
                )
            output = "\n".join(captured.output)
            self.assertIn("OAuth disabled", output)
            self.assertIn(str(missing), output)

            self.assertFalse(app.config[constants.CONFIG_KEY]["enabled"])
            runtime = app.extensions[constants.RUNTIME_EXTENSION_KEY]
            self.assertIsNone(runtime.verifier)
            rules = {rule.rule for rule in app.url_map.iter_rules()}
            self.assertNotIn("/oauth-callback", rules)

            client = app.test_client()
            response = client.get("/protected")
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.get_json(), {"user": None, "skipped": True})
            self.assertEqual(client.get("/oauth-callback").status_code, 404)

    def test_missing_config_disabled_does_not_mask_bad_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            broken = Path(tmp) / "broken.json"
            broken.write_text("{not json", encoding="utf-8")
            app = Flask(__name__)
            app.secret_key = s.CLIENT_APP_SECRET
            with self.assertRaises(OAuthConfigError):
                oauth.init_app(
                    app, config_file=str(broken), missing_config="disabled"
                )
            self.assertNotIn(constants.RUNTIME_EXTENSION_KEY, app.extensions)

    def test_invalid_missing_config_value_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "does-not-exist.json"
            app = Flask(__name__)
            app.secret_key = s.CLIENT_APP_SECRET
            with self.assertRaises(OAuthConfigError):
                oauth.init_app(app, config_file=str(missing), missing_config="ignore")
            self.assertNotIn(constants.RUNTIME_EXTENSION_KEY, app.extensions)


class IsOAuthSkippedTests(unittest.TestCase):
    mock: s.MockServer

    @classmethod
    def setUpClass(cls) -> None:
        cls.mock = s.start_mock_server()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.mock.stop()

    def test_uninitialized_app_or_missing_context_counts_as_skipped(self) -> None:
        app = Flask(__name__)
        with app.test_request_context("/"):
            self.assertTrue(oauth.is_oauth_skipped())
            self.assertTrue(oauth._is_oauth_skipped())
        # Outside an app/request context nothing is initialized.
        self.assertTrue(oauth.is_oauth_skipped())
        self.assertTrue(oauth._is_oauth_skipped())

    def test_enabled_app_reports_not_skipped(self) -> None:
        client_app = s.make_client_app(self.mock.url)
        try:
            payload = client_app.app.test_client().get("/skip-status").get_json()
            self.assertFalse(payload["skipped"])
            self.assertFalse(payload["alias"])
            self.assertTrue(payload["alias_is_same"])
        finally:
            client_app.cleanup()

    def test_whitelist_match_skips_oauth(self) -> None:
        client_app = s.make_client_app(self.mock.url, whitelist=["10.0.0.1"])
        try:
            client = client_app.app.test_client()
            matched = client.get(
                "/skip-status", environ_base={"REMOTE_ADDR": "10.0.0.1"}
            ).get_json()
            self.assertTrue(matched["skipped"])
            self.assertTrue(matched["alias"])
            other = client.get(
                "/skip-status", environ_base={"REMOTE_ADDR": "10.0.0.2"}
            ).get_json()
            self.assertFalse(other["skipped"])

            protected = client.get(
                "/protected", environ_base={"REMOTE_ADDR": "10.0.0.1"}
            )
            self.assertEqual(protected.status_code, 200)
            self.assertIsNone(protected.get_json()["user"])
        finally:
            client_app.cleanup()

    def test_resolve_real_ip_uses_forwarded_header_only_when_enabled(self) -> None:
        client_app = s.make_client_app(
            self.mock.url, whitelist=["10.9.9.9"], resolve_real_ip=True
        )
        try:
            client = client_app.app.test_client()
            with_header = client.get(
                "/skip-status",
                environ_base={"REMOTE_ADDR": "1.2.3.4"},
                headers={"X-Real-IP": "10.9.9.9"},
            ).get_json()
            self.assertTrue(with_header["skipped"])
            without_header = client.get(
                "/skip-status", environ_base={"REMOTE_ADDR": "1.2.3.4"}
            ).get_json()
            self.assertFalse(without_header["skipped"])
        finally:
            client_app.cleanup()

        no_proxy_app = s.make_client_app(
            self.mock.url, whitelist=["10.9.9.9"], resolve_real_ip=False
        )
        try:
            client = no_proxy_app.app.test_client()
            spoofed = client.get(
                "/skip-status",
                environ_base={"REMOTE_ADDR": "1.2.3.4"},
                headers={"X-Real-IP": "10.9.9.9"},
            ).get_json()
            self.assertFalse(spoofed["skipped"])
        finally:
            no_proxy_app.cleanup()

    def test_public_helper_is_exported_with_compat_alias(self) -> None:
        self.assertIn("is_oauth_skipped", oauth.__all__)
        self.assertIn("_is_oauth_skipped", oauth.__all__)
        self.assertIs(oauth._is_oauth_skipped, oauth.is_oauth_skipped)
        from auth_connect.core.flask_integration import (
            _is_oauth_skipped as core_alias,
            is_oauth_skipped as core_public,
        )

        self.assertIs(core_alias, core_public)
        self.assertIs(core_public, oauth.is_oauth_skipped)


if __name__ == "__main__":
    unittest.main()
