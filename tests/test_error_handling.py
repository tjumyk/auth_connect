"""D-8: only invalid_grant clears the local session; other token errors keep it."""

from __future__ import annotations

import unittest
from unittest.mock import patch

import requests

import _support as s
from auth_connect.core import constants
from auth_connect.core.exceptions import OAuthAPIError, OAuthRequestError

TOKEN_KEYS = (
    constants.SESSION_UID_KEY,
    constants.SESSION_ACCESS_TOKEN_KEY,
    constants.SESSION_REFRESH_TOKEN_KEY,
)


class RefreshErrorHandlingTests(unittest.TestCase):
    mock: s.MockServer

    @classmethod
    def setUpClass(cls) -> None:
        cls.mock = s.start_mock_server()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.mock.stop()

    def setUp(self) -> None:
        self._reset_mock()
        self.client_app = s.make_client_app(self.mock.url)
        self.client = self.client_app.app.test_client()

    def tearDown(self) -> None:
        self._reset_mock()
        self.client_app.cleanup()

    def _reset_mock(self) -> None:
        cfg = self.mock.config
        cfg.forced_refresh_error = None
        cfg.forced_refresh_retry_after = None
        cfg.forced_code_error = None
        cfg.forced_code_retry_after = None

    def _login_and_expire(self, user_id: int = 1) -> dict:
        s.login(self.client, self.mock.url, user_id=user_id)
        s.force_token_expiry(self.client_app.app, self.client)
        return s.read_session(self.client_app.app, self.client)

    def _assert_tokens_preserved(self, before: dict, after: dict) -> None:
        for key in TOKEN_KEYS:
            self.assertEqual(after.get(key), before.get(key), key)

    def _refresh_count(self) -> int:
        return len(s.token_requests(self.mock.state, "refresh_token"))

    def test_refresh_429_preserves_session_and_is_retryable(self) -> None:
        self.mock.config.forced_refresh_error = ("invalid_client", 429)
        self.mock.config.forced_refresh_retry_after = "42"
        baseline = self._login_and_expire()

        # HTML clients get a 429 error page, not a login redirect.
        html_response = self.client.get("/protected")
        self.assertEqual(html_response.status_code, 429)
        self.assertEqual(html_response.headers.get("Retry-After"), "42")
        self.assertIn("text/html", html_response.content_type)
        self._assert_tokens_preserved(baseline, s.read_session(self.client_app.app, self.client))

        # JSON clients get the same status plus a machine-readable retry hint.
        json_response = self.client.get(
            "/protected", headers={"Accept": "application/json"}
        )
        self.assertEqual(json_response.status_code, 429)
        self.assertEqual(json_response.headers.get("Retry-After"), "42")
        payload = json_response.get_json()
        self.assertEqual(payload["code"], "invalid_client")
        self.assertEqual(payload["retry_after"], "42")
        self.assertIn("forced token endpoint error", payload["msg"])
        self.assertNotIn("redirect_url", payload)
        self._assert_tokens_preserved(baseline, s.read_session(self.client_app.app, self.client))

        # Clearing the upstream failure makes the next request succeed with a
        # rotated token pair: the session survived the transient 429 intact.
        self.mock.config.forced_refresh_error = None
        self.mock.config.forced_refresh_retry_after = None
        retry_response = self.client.get(
            "/protected", headers={"Accept": "application/json"}
        )
        self.assertEqual(retry_response.status_code, 200)
        self.assertEqual(retry_response.get_json()["uid"], 1)
        after = s.read_session(self.client_app.app, self.client)
        self.assertNotEqual(after[constants.SESSION_ACCESS_TOKEN_KEY],
                            baseline[constants.SESSION_ACCESS_TOKEN_KEY])
        self.assertNotEqual(after[constants.SESSION_REFRESH_TOKEN_KEY],
                            baseline[constants.SESSION_REFRESH_TOKEN_KEY])

    def test_refresh_400_invalid_request_preserves_session(self) -> None:
        self.mock.config.forced_refresh_error = ("invalid_request", 400)
        baseline = self._login_and_expire()
        response = self.client.get("/protected", headers={"Accept": "application/json"})
        self.assertEqual(response.status_code, 502)
        payload = response.get_json()
        self.assertEqual(payload["code"], "invalid_request")
        self.assertNotIn("redirect_url", payload)
        self._assert_tokens_preserved(baseline, s.read_session(self.client_app.app, self.client))

        self.mock.config.forced_refresh_error = None
        self.assertEqual(self.client.get("/protected").status_code, 200)

    def test_refresh_400_unsupported_grant_type_preserves_session(self) -> None:
        self.mock.config.forced_refresh_error = ("unsupported_grant_type", 400)
        baseline = self._login_and_expire()
        response = self.client.get("/protected", headers={"Accept": "application/json"})
        self.assertEqual(response.status_code, 502)
        self.assertEqual(response.get_json()["code"], "unsupported_grant_type")
        self._assert_tokens_preserved(baseline, s.read_session(self.client_app.app, self.client))

    def test_refresh_401_invalid_client_preserves_session(self) -> None:
        self.mock.config.forced_refresh_error = ("invalid_client", 401)
        baseline = self._login_and_expire()
        response = self.client.get("/protected", headers={"Accept": "application/json"})
        self.assertEqual(response.status_code, 502)
        self.assertEqual(response.get_json()["code"], "invalid_client")
        self.assertNotIn("redirect_url", response.get_json())
        self._assert_tokens_preserved(baseline, s.read_session(self.client_app.app, self.client))

    def test_refresh_500_preserves_session(self) -> None:
        self.mock.config.forced_refresh_error = ("server_error", 500)
        baseline = self._login_and_expire()
        response = self.client.get("/protected", headers={"Accept": "application/json"})
        self.assertEqual(response.status_code, 502)
        self.assertEqual(response.get_json()["code"], "server_error")
        self._assert_tokens_preserved(baseline, s.read_session(self.client_app.app, self.client))

    def test_refresh_network_error_preserves_session(self) -> None:
        baseline = self._login_and_expire()
        with patch(
            "auth_connect.core.client.requests.post",
            side_effect=requests.ConnectionError("connection refused"),
        ):
            response = self.client.get("/protected", headers={"Accept": "application/json"})
        self.assertEqual(response.status_code, 502)
        self.assertIn("token endpoint", response.get_json()["msg"])
        self.assertNotIn("redirect_url", response.get_json())
        self._assert_tokens_preserved(baseline, s.read_session(self.client_app.app, self.client))

    def test_refresh_other_4xx_error_preserves_session(self) -> None:
        self.mock.config.forced_refresh_error = ("invalid_scope", 400)
        baseline = self._login_and_expire()
        response = self.client.get("/protected", headers={"Accept": "application/json"})
        self.assertEqual(response.status_code, 502)
        self.assertEqual(response.get_json()["code"], "invalid_scope")
        self._assert_tokens_preserved(baseline, s.read_session(self.client_app.app, self.client))

    def test_refresh_invalid_grant_clears_session_and_requires_login(self) -> None:
        self.mock.config.forced_refresh_error = ("invalid_grant", 400)
        self._login_and_expire()
        response = self.client.get("/protected")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/oidc/authorize", response.headers["Location"])
        session_data = s.read_session(self.client_app.app, self.client)
        for key in TOKEN_KEYS:
            self.assertNotIn(key, session_data)
        self.assertIn(constants.SESSION_PENDING_KEY, session_data)

    def test_profile_401_then_refresh_429_preserves_session(self) -> None:
        s.login(self.client, self.mock.url, user_id=1)
        baseline = s.read_session(self.client_app.app, self.client)
        self.mock.state.revoke_access_only()
        self.mock.config.forced_refresh_error = ("invalid_client", 429)
        self.mock.config.forced_refresh_retry_after = "9"

        response = self.client.get("/protected", headers={"Accept": "application/json"})
        self.assertEqual(response.status_code, 429)
        self.assertEqual(response.headers.get("Retry-After"), "9")
        self.assertEqual(response.get_json()["code"], "invalid_client")
        self._assert_tokens_preserved(baseline, s.read_session(self.client_app.app, self.client))

        self.mock.config.forced_refresh_error = None
        self.mock.config.forced_refresh_retry_after = None
        retry_response = self.client.get("/protected", headers={"Accept": "application/json"})
        self.assertEqual(retry_response.status_code, 200)
        self.assertEqual(retry_response.get_json()["uid"], 1)

    def test_profile_429_preserves_session_and_retry_after(self) -> None:
        s.login(self.client, self.mock.url, user_id=1)
        baseline = s.read_session(self.client_app.app, self.client)
        with patch(
            "auth_connect.core.client.request_oauth_user",
            side_effect=OAuthRequestError(
                "too many requests", code="rate_limited", status=429, retry_after="5"
            ),
        ):
            response = self.client.get("/protected", headers={"Accept": "application/json"})
        self.assertEqual(response.status_code, 429)
        self.assertEqual(response.headers.get("Retry-After"), "5")
        payload = response.get_json()
        self.assertEqual(payload["code"], "rate_limited")
        self.assertEqual(payload["retry_after"], "5")
        self._assert_tokens_preserved(baseline, s.read_session(self.client_app.app, self.client))
        # Retry succeeds once the upstream throttling ends; no re-login happened.
        self.assertEqual(self.client.get("/protected").status_code, 200)

    def _assert_profile_rejection_after_refresh_clears_session(self, status: int) -> None:
        s.login(self.client, self.mock.url, user_id=1)
        before_refresh = self._refresh_count()
        errors = [
            OAuthRequestError("rejected", detail="x", status=status),
            OAuthRequestError("rejected again", detail="x", status=status),
        ]
        with patch(
            "auth_connect.core.client.request_oauth_user", side_effect=errors
        ) as mocked:
            response = self.client.get("/protected")
        self.assertEqual(mocked.call_count, 2)
        self.assertEqual(self._refresh_count(), before_refresh + 1)
        self.assertEqual(response.status_code, 302)
        self.assertIn("/oidc/authorize", response.headers["Location"])
        data = s.read_session(self.client_app.app, self.client)
        for key in TOKEN_KEYS:
            self.assertNotIn(key, data)

    def test_profile_401_after_successful_refresh_still_clears_session(self) -> None:
        self._assert_profile_rejection_after_refresh_clears_session(401)

    def test_profile_403_after_successful_refresh_still_clears_session(self) -> None:
        self._assert_profile_rejection_after_refresh_clears_session(403)


class CallbackTokenErrorTests(unittest.TestCase):
    mock: s.MockServer

    @classmethod
    def setUpClass(cls) -> None:
        cls.mock = s.start_mock_server()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.mock.stop()

    def setUp(self) -> None:
        self._reset_mock()
        self.client_app = s.make_client_app(self.mock.url)
        self.client = self.client_app.app.test_client()
        s.login(self.client, self.mock.url, user_id=1)
        self.baseline = s.read_session(self.client_app.app, self.client)

    def tearDown(self) -> None:
        self._reset_mock()
        self.client_app.cleanup()

    def _reset_mock(self) -> None:
        cfg = self.mock.config
        cfg.forced_code_error = None
        cfg.forced_code_retry_after = None

    def _callback_for_relogin(self) -> str:
        authorize_url = s.start_pending_login(
            self.client_app.app, self.client, self.mock.url
        )
        authorize_response = s.authorize_at_mock(authorize_url, user_id=1)
        self.assertEqual(authorize_response.status_code, 302)
        return s.callback_path_from(authorize_response.headers["Location"])

    def _assert_existing_session_preserved(self) -> None:
        current = s.read_session(self.client_app.app, self.client)
        for key in TOKEN_KEYS:
            self.assertEqual(current.get(key), self.baseline.get(key), key)

    def test_callback_429_preserves_existing_session(self) -> None:
        callback_path = self._callback_for_relogin()
        self.mock.config.forced_code_error = ("invalid_client", 429)
        self.mock.config.forced_code_retry_after = "17"
        response = self.client.get(callback_path, headers={"Accept": "application/json"})
        self.assertEqual(response.status_code, 429)
        self.assertEqual(response.headers.get("Retry-After"), "17")
        payload = response.get_json()
        self.assertEqual(payload["code"], "invalid_client")
        self.assertEqual(payload["retry_after"], "17")
        self._assert_existing_session_preserved()
        self.assertEqual(self.client.get("/protected").status_code, 200)

        # Retry after the upstream recovers.
        self.mock.config.forced_code_error = None
        self.mock.config.forced_code_retry_after = None
        callback_path = self._callback_for_relogin()
        retried = self.client.get(callback_path)
        self.assertEqual(retried.status_code, 302)

    def test_callback_400_invalid_request_returns_502_and_preserves_session(self) -> None:
        callback_path = self._callback_for_relogin()
        self.mock.config.forced_code_error = ("invalid_request", 400)
        response = self.client.get(callback_path, headers={"Accept": "application/json"})
        self.assertEqual(response.status_code, 502)
        self.assertEqual(response.get_json()["code"], "invalid_request")
        self._assert_existing_session_preserved()
        self.assertEqual(self.client.get("/protected").status_code, 200)

    def test_callback_401_invalid_client_returns_502_and_preserves_session(self) -> None:
        callback_path = self._callback_for_relogin()
        self.mock.config.forced_code_error = ("invalid_client", 401)
        response = self.client.get(callback_path, headers={"Accept": "application/json"})
        self.assertEqual(response.status_code, 502)
        self.assertEqual(response.get_json()["code"], "invalid_client")
        self._assert_existing_session_preserved()
        self.assertEqual(self.client.get("/protected").status_code, 200)

    def test_callback_network_error_preserves_existing_session(self) -> None:
        callback_path = self._callback_for_relogin()
        with patch(
            "auth_connect.core.client.request_access_token",
            side_effect=OAuthAPIError("token endpoint unreachable"),
        ):
            response = self.client.get(callback_path, headers={"Accept": "application/json"})
        self.assertEqual(response.status_code, 502)
        self._assert_existing_session_preserved()
        self.assertEqual(self.client.get("/protected").status_code, 200)

    def test_callback_invalid_grant_clears_existing_session(self) -> None:
        callback_path = self._callback_for_relogin()
        self.mock.config.forced_code_error = ("invalid_grant", 400)
        response = self.client.get(callback_path, headers={"Accept": "application/json"})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.get_json()["code"], "invalid_grant")
        data = s.read_session(self.client_app.app, self.client)
        for key in TOKEN_KEYS:
            self.assertNotIn(key, data)
        self.assertEqual(self.client.get("/protected").status_code, 302)


if __name__ == "__main__":
    unittest.main()
