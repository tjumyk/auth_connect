"""End-to-end tests for auth_connect v2 against the mock OIDC provider.

Covers DS-01..04, O3-A (profile/admin via /api/account/me), D2-2 (require_mfa,
acr_values, acr/amr), optional S256 PKCE, and O2-A config assumptions.
"""

from __future__ import annotations

import time
import unittest
from unittest.mock import patch

import requests

import _support as s
from auth_connect import oauth
from auth_connect.core import constants
from auth_connect.core.exceptions import (
    OAuthAPIError,
)

MFA_ACR = constants.MFA_ACR


class FlowTestCase(unittest.TestCase):
    mock: s.MockServer

    @classmethod
    def setUpClass(cls) -> None:
        cls.mock = s.start_mock_server()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.mock.stop()

    def setUp(self) -> None:
        self.client_app = s.make_client_app(self.mock.url)
        self.client = self.client_app.app.test_client()

    def tearDown(self) -> None:
        self.client_app.cleanup()

    def assert_no_login_session(self, client=None) -> None:
        client = client or self.client
        data = s.read_session(self.client_app.app, client)
        for key in (
            constants.SESSION_UID_KEY,
            constants.SESSION_ACCESS_TOKEN_KEY,
            constants.SESSION_REFRESH_TOKEN_KEY,
        ):
            self.assertNotIn(key, data)


class AuthorizationCodeFlowTests(FlowTestCase):
    def test_login_flow_sets_session_and_returns_profile_and_groups(self) -> None:
        result = s.login(self.client, self.mock.url, user_id=1)

        self.assertEqual(result.callback_response.status_code, 302)
        self.assertEqual(
            result.callback_response.headers["Location"],
            "http://localhost:3000/protected",
        )
        # The callback carries a code + state, never a v1 token or query secret.
        callback_query = s.query_dict(result.callback_url)
        self.assertIn("code", callback_query)
        self.assertEqual(callback_query["state"], result.authorize_params["state"])
        self.assertNotIn("token", callback_query)

        response = self.client.get("/protected")
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertEqual(payload["uid"], 1)
        self.assertEqual(payload["user"]["id"], 1)
        self.assertEqual(payload["user"]["name"], "Mock Admin")
        self.assertIn("admin", [g["name"] for g in payload["user"]["groups"]])

        session_data = s.read_session(self.client_app.app, self.client)
        self.assertEqual(session_data[constants.SESSION_UID_KEY], 1)
        self.assertTrue(session_data[constants.SESSION_ACCESS_TOKEN_KEY])
        self.assertTrue(session_data[constants.SESSION_REFRESH_TOKEN_KEY])
        self.assertIn(constants.SESSION_TOKEN_EXPIRES_AT_KEY, session_data)

    def test_state_is_random_not_a_fixed_constant(self) -> None:
        _, url_a, params_a = s.begin_login(self.client)
        _, url_b, params_b = s.begin_login(self.client)
        self.assertNotEqual(params_a["state"], params_b["state"])
        self.assertNotIn(params_a["state"], ("new_request", "request_error"))
        self.assertGreaterEqual(len(params_a["state"]), 32)
        self.assertNotEqual(url_a, url_b)

    def test_state_nonce_and_verifier_are_stored_in_session(self) -> None:
        _, _, params = s.begin_login(self.client, "/protected?k=v")
        pending = s.read_session(self.client_app.app, self.client)[
            constants.SESSION_PENDING_KEY
        ]
        self.assertEqual(pending["state"], params["state"])
        self.assertEqual(pending["nonce"], params["nonce"])
        self.assertEqual(pending["redirect_uri"], s.CALLBACK_URL)
        self.assertEqual(pending["original_path"], "/protected?k=v")
        self.assertTrue(pending["code_verifier"])
        self.assertIn("created_at", pending)

    def test_legacy_v1_token_callback_is_rejected(self) -> None:
        _, _, params = s.begin_login(self.client)
        before = len(s.token_requests(self.mock.state))
        response = self.client.get(
            "/oauth-callback?state=%s&token=legacy-authorize-token" % params["state"],
            headers={"Accept": "application/json"},
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.get_json()["code"], "invalid_request")
        self.assertEqual(len(s.token_requests(self.mock.state)), before)
        self.assert_no_login_session()

    def test_callback_without_state_is_rejected(self) -> None:
        _, authorize_url, params = s.begin_login(self.client)
        authorize_response = s.authorize_at_mock(authorize_url, user_id=1)
        callback_path = s.callback_path_from(authorize_response.headers["Location"])
        no_state = callback_path.replace("&state=" + params["state"], "")
        self.assertNotIn("state=", no_state)
        response = self.client.get(no_state, headers={"Accept": "application/json"})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.get_json()["code"], "invalid_state")
        self.assert_no_login_session()

    def test_callback_with_wrong_state_is_rejected_and_pending_state_survives(self) -> None:
        _, authorize_url, params = s.begin_login(self.client)
        authorize_response = s.authorize_at_mock(authorize_url, user_id=1)
        callback_url = authorize_response.headers["Location"]
        tampered = callback_url.replace("state=" + params["state"], "state=" + "x" * 43)
        response = self.client.get(
            s.callback_path_from(tampered), headers={"Accept": "application/json"}
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.get_json()["code"], "invalid_state")
        self.assert_no_login_session()

        # The genuine callback still works: a stray/forged attempt did not
        # consume the pending login state.
        genuine = self.client.get(s.callback_path_from(callback_url))
        self.assertEqual(genuine.status_code, 302)
        self.assertEqual(self.client.get("/protected").status_code, 200)

    def test_callback_replay_is_rejected_and_existing_session_survives(self) -> None:
        result = s.login(self.client, self.mock.url, user_id=1)
        self.assertEqual(result.callback_response.status_code, 302)
        replay = self.client.get(s.callback_path_from(result.callback_url))
        self.assertEqual(replay.status_code, 400)
        self.assertEqual(self.client.get("/protected").status_code, 200)

    def test_callback_without_pending_login_is_rejected_without_token_exchange(self) -> None:
        before = len(s.token_requests(self.mock.state))
        fresh = self.client_app.app.test_client()
        response = fresh.get(
            "/oauth-callback?code=abc&state=fabricated", headers={"Accept": "application/json"}
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.get_json()["code"], "invalid_state")
        self.assertEqual(len(s.token_requests(self.mock.state)), before)
        self.assert_no_login_session(fresh)

    def test_expired_state_is_rejected_before_token_exchange(self) -> None:
        _, authorize_url, params = s.begin_login(self.client)
        authorize_response = s.authorize_at_mock(authorize_url, user_id=1)
        callback_path = s.callback_path_from(authorize_response.headers["Location"])
        data = s.read_session(self.client_app.app, self.client)
        data[constants.SESSION_PENDING_KEY]["created_at"] = time.time() - 10_000
        s.write_session(self.client_app.app, self.client, data)

        before = len(s.token_requests(self.mock.state))
        response = self.client.get(callback_path, headers={"Accept": "application/json"})
        self.assertEqual(response.status_code, 400)
        payload = response.get_json()
        self.assertEqual(payload["code"], "invalid_state")
        self.assertEqual(payload["detail"], "state_expired")
        self.assertEqual(len(s.token_requests(self.mock.state)), before)
        self.assert_no_login_session()

    def test_missing_code_with_valid_state_is_rejected(self) -> None:
        _, _, params = s.begin_login(self.client)
        response = self.client.get(
            "/oauth-callback?state=" + params["state"],
            headers={"Accept": "application/json"},
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.get_json()["code"], "invalid_request")
        self.assert_no_login_session()

    def test_provider_error_is_mapped_and_html_is_escaped(self) -> None:
        _, _, params = s.begin_login(self.client)
        malicious = "<script>alert('xss')</script>"
        response = self.client.get(
            "/oauth-callback?state=%s&error=access_denied&error_description=%s"
            % (params["state"], requests.utils.quote(malicious)),
            headers={"Accept": "text/html"},
        )
        self.assertEqual(response.status_code, 403)
        body = response.get_data(as_text=True)
        self.assertNotIn("<script>", body)
        self.assertIn("&lt;script&gt;", body)
        self.assert_no_login_session()

    def test_post_login_redirect_keeps_local_path_and_ignores_query_original_path(self) -> None:
        _, authorize_url, _ = s.begin_login(self.client, "/protected?tab=2")
        authorize_response = s.authorize_at_mock(authorize_url, user_id=1)
        callback_path = s.callback_path_from(authorize_response.headers["Location"])
        # A forged original_path in the callback query must not be trusted.
        callback_path += "&original_path=" + requests.utils.quote("https://evil.example/")
        response = self.client.get(callback_path)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(
            response.headers["Location"], "http://localhost:3000/protected?tab=2"
        )

    def test_json_client_original_path_from_referrer(self) -> None:
        response = self.client.get(
            "/protected?x=1",
            headers={
                "Accept": "application/json",
                "Referer": "http://localhost:3000/some/page?q=1",
            },
        )
        self.assertEqual(response.status_code, 401)
        payload = response.get_json()
        self.assertIn("/oidc/authorize", payload["redirect_url"])
        pending = s.read_session(self.client_app.app, self.client)[constants.SESSION_PENDING_KEY]
        self.assertEqual(pending["original_path"], "/some/page?q=1")

        authorize_response = s.authorize_at_mock(payload["redirect_url"], user_id=1)
        callback_url = authorize_response.headers["Location"]
        callback = self.client.get(s.callback_path_from(callback_url))
        self.assertEqual(callback.status_code, 302)
        self.assertEqual(
            callback.headers["Location"], "http://localhost:3000/some/page?q=1"
        )

    def test_requires_login_json_returns_401_with_authorize_url(self) -> None:
        response = self.client.get("/protected", headers={"Accept": "application/json"})
        self.assertEqual(response.status_code, 401)
        payload = response.get_json()
        self.assertEqual(payload["msg"], "authentication required")
        params = s.query_dict(payload["redirect_url"])
        self.assertEqual(params["client_id"], "101")
        self.assertEqual(params["response_type"], "code")
        self.assertEqual(params["redirect_uri"], s.CALLBACK_URL)
        self.assertIn("openid", params["scope"].split())
        self.assertTrue(params["state"])
        self.assertTrue(params["nonce"])
        self.assertEqual(params["code_challenge_method"], "S256")

    def test_pkce_default_sends_s256_and_verifier_matches(self) -> None:
        _, _, params = s.begin_login(self.client)
        self.assertEqual(params["code_challenge_method"], "S256")
        pending = s.read_session(self.client_app.app, self.client)[constants.SESSION_PENDING_KEY]
        verifier = pending["code_verifier"]
        self.assertGreaterEqual(len(verifier), 43)
        self.assertLessEqual(len(verifier), 128)
        from auth_connect.core.oidc import pkce_challenge

        self.assertEqual(params["code_challenge"], pkce_challenge(verifier))
        # The mock verifies the verifier at the token endpoint, so completing
        # the flow proves the verifier was sent in the token request body.
        result = s.login(self.client, self.mock.url, user_id=1)
        self.assertEqual(result.callback_response.status_code, 302)
        self.assertEqual(self.client.get("/protected").status_code, 200)

    def test_pkce_can_be_disabled(self) -> None:
        self.client_app.cleanup()
        self.client_app = s.make_client_app(self.mock.url, client={"pkce": False})
        self.client = self.client_app.app.test_client()
        _, _, params = s.begin_login(self.client)
        self.assertNotIn("code_challenge", params)
        self.assertNotIn("code_challenge_method", params)
        pending = s.read_session(self.client_app.app, self.client)[constants.SESSION_PENDING_KEY]
        self.assertIsNone(pending["code_verifier"])
        result = s.login(self.client, self.mock.url, user_id=1)
        self.assertEqual(result.callback_response.status_code, 302)

    def test_token_exchange_sends_secret_in_body_not_query(self) -> None:
        before = len(s.token_requests(self.mock.state, "authorization_code"))
        result = s.login(self.client, self.mock.url, user_id=1)
        self.assertEqual(result.callback_response.status_code, 302)
        entries = s.token_requests(self.mock.state, "authorization_code")
        self.assertEqual(len(entries), before + 1)
        entry = entries[-1]
        self.assertEqual(entry["query"], "")
        self.assertIn("client_secret", entry["form_keys"])
        self.assertIn("client_id", entry["form_keys"])
        self.assertIn("code", entry["form_keys"])
        self.assertIn("redirect_uri", entry["form_keys"])
        self.assertIn("code_verifier", entry["form_keys"])

    def test_mock_rejects_token_secret_in_query_string(self) -> None:
        response = requests.post(
            self.mock.url + "/oidc/token?grant_type=authorization_code&client_id=101"
            "&client_secret=%s&code=x&redirect_uri=%s" % (s.CLIENT_SECRET, s.CALLBACK_URL),
            allow_redirects=False,
            timeout=10,
        )
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.json()["error"], "invalid_client")

    def test_profile_requests_use_bearer_and_never_query_token(self) -> None:
        result = s.login(self.client, self.mock.url, user_id=1)
        self.assertEqual(result.callback_response.status_code, 302)
        self.client.get("/protected")
        before = len(s.account_requests(self.mock.state))
        self.client.get("/protected")
        entries = s.account_requests(self.mock.state)[before:]
        self.assertEqual(len(entries), 1)
        entry = entries[0]
        self.assertEqual(entry["query"], "")
        self.assertTrue(entry["has_auth_header"])
        self.assertEqual(entry["auth_scheme"], "bearer")

        # A valid access token in the query string is refused by the server.
        token = s.read_session(self.client_app.app, self.client)[constants.SESSION_ACCESS_TOKEN_KEY]
        query_only = requests.get(
            self.mock.url + "/api/account/me",
            params={"oauth_token": token},
            allow_redirects=False,
            timeout=10,
        )
        self.assertEqual(query_only.status_code, 401)
        bearer = requests.get(
            self.mock.url + "/api/account/me",
            headers={"Authorization": "Bearer " + token},
            allow_redirects=False,
            timeout=10,
        )
        self.assertEqual(bearer.status_code, 200)
        self.assertIn("groups", bearer.json())

    def test_requires_admin_uses_profile_groups(self) -> None:
        s.login(self.client, self.mock.url, user_id=1)
        response = self.client.get("/admin")
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.get_json()["ok"])

        normal_client = self.client_app.app.test_client()
        s.login(normal_client, self.mock.url, user_id=2)
        denied = normal_client.get("/admin")
        self.assertEqual(denied.status_code, 403)
        self.assertEqual(denied.get_json()["msg"], "admin required")

    def test_requires_admin_unauthenticated_redirects_or_401(self) -> None:
        response = self.client.get("/admin")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/oidc/authorize", response.headers["Location"])

        api_response = self.client.get("/admin", headers={"Accept": "application/json"})
        self.assertEqual(api_response.status_code, 401)
        self.assertIn("redirect_url", api_response.get_json())

    def test_whitelisted_and_disabled_skip_oauth(self) -> None:
        self.client_app.cleanup()
        self.client_app = s.make_client_app(
            self.mock.url, whitelist=["10.0.0.1"], resolve_real_ip=False
        )
        client = self.client_app.app.test_client()
        response = client.get("/protected", environ_base={"REMOTE_ADDR": "10.0.0.1"})
        self.assertEqual(response.status_code, 200)
        self.assertIsNone(response.get_json()["user"])
        self.assertIsNone(response.get_json()["uid"])
        # requires_admin still refuses when OAuth is skipped.
        denied = client.get("/admin", environ_base={"REMOTE_ADDR": "10.0.0.1"})
        self.assertEqual(denied.status_code, 401)

        self.client_app.cleanup()
        self.client_app = s.make_client_app(self.mock.url, enabled=False)
        client = self.client_app.app.test_client()
        response = client.get("/protected")
        self.assertEqual(response.status_code, 200)
        self.assertIsNone(response.get_json()["user"])

    def test_clear_user_removes_all_oauth_session_state(self) -> None:
        s.login(self.client, self.mock.url, user_id=1)
        self.assertEqual(self.client.get("/protected").status_code, 200)
        response = self.client.get("/logout-test")
        self.assertEqual(response.status_code, 200)
        data = s.read_session(self.client_app.app, self.client)
        for key in (
            constants.SESSION_UID_KEY,
            constants.SESSION_ACCESS_TOKEN_KEY,
            constants.SESSION_REFRESH_TOKEN_KEY,
            constants.SESSION_ACR_KEY,
            constants.SESSION_AMR_KEY,
            constants.SESSION_PENDING_KEY,
        ):
            self.assertNotIn(key, data)

    def test_login_callback_can_intercept_requests(self) -> None:
        seen: list[str] = []

        def callback(user):
            seen.append(user.name)
            return None

        self.client_app.cleanup()
        self.client_app = s.make_client_app(self.mock.url, login_callback=callback)
        self.client = self.client_app.app.test_client()
        result = s.login(self.client, self.mock.url, user_id=2)
        self.assertEqual(result.callback_response.status_code, 302)
        response = self.client.get("/protected")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(seen, ["Mock User"])

        def intercept(user):
            from flask import jsonify

            return jsonify(intercepted=user.id), 202

        self.client_app.cleanup()
        self.client_app = s.make_client_app(self.mock.url, login_callback=intercept)
        self.client = self.client_app.app.test_client()
        s.login(self.client, self.mock.url, user_id=2)
        intercepted = self.client.get("/protected")
        self.assertEqual(intercepted.status_code, 202)
        self.assertEqual(intercepted.get_json(), {"intercepted": 2})


class RefreshFlowTests(FlowTestCase):
    def test_expired_access_token_is_refreshed_automatically(self) -> None:
        s.login(self.client, self.mock.url, user_id=1)
        before_session = s.read_session(self.client_app.app, self.client)
        old_access = before_session[constants.SESSION_ACCESS_TOKEN_KEY]
        old_refresh = before_session[constants.SESSION_REFRESH_TOKEN_KEY]
        s.force_token_expiry(self.client_app.app, self.client)

        before = len(s.token_requests(self.mock.state, "refresh_token"))
        response = self.client.get("/protected")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["uid"], 1)
        self.assertEqual(len(s.token_requests(self.mock.state, "refresh_token")), before + 1)

        after_session = s.read_session(self.client_app.app, self.client)
        self.assertNotEqual(after_session[constants.SESSION_ACCESS_TOKEN_KEY], old_access)
        self.assertNotEqual(after_session[constants.SESSION_REFRESH_TOKEN_KEY], old_refresh)
        self.assertEqual(after_session[constants.SESSION_UID_KEY], 1)

        # Profile retry used the rotated access token.
        latest_profile = s.account_requests(self.mock.state)[-1]
        self.assertEqual(latest_profile["auth_scheme"], "bearer")

    def test_proactive_refresh_inside_leeway_avoids_profile_rejection(self) -> None:
        s.login(self.client, self.mock.url, user_id=1)
        data = s.read_session(self.client_app.app, self.client)
        data[constants.SESSION_TOKEN_EXPIRES_AT_KEY] = time.time() + 10  # < 30s leeway
        s.write_session(self.client_app.app, self.client, data)
        before_refresh = len(s.token_requests(self.mock.state, "refresh_token"))
        before_profile = len(s.account_requests(self.mock.state))
        response = self.client.get("/protected")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            len(s.token_requests(self.mock.state, "refresh_token")), before_refresh + 1
        )
        # Refreshed before calling the profile endpoint: one call, no 401 round-trip.
        self.assertEqual(len(s.account_requests(self.mock.state)), before_profile + 1)

    def test_concurrent_refresh_is_single_flight(self) -> None:
        s.login(self.client, self.mock.url, user_id=1)
        session_data = s.force_token_expiry(self.client_app.app, self.client)
        old_refresh = session_data[constants.SESSION_REFRESH_TOKEN_KEY]
        cookie = s.session_cookie_value(self.client)
        before = len(s.token_requests(self.mock.state, "refresh_token"))

        responses = s.concurrent_gets(self.client_app.app, cookie, "/protected", count=6)
        self.assertTrue(all(r is not None for r in responses))
        self.assertEqual([r.status_code for r in responses], [200] * 6)
        self.assertTrue(all(r.get_json()["uid"] == 1 for r in responses))
        self.assertEqual(len(s.token_requests(self.mock.state, "refresh_token")), before + 1)

        # One rotation happened; no replay/family revocation.
        row = self.mock.state.refresh_tokens[old_refresh]
        self.assertTrue(row["used"])
        family = row["family"]
        family_rows = [
            (token, r)
            for token, r in self.mock.state.refresh_tokens.items()
            if r["family"] == family
        ]
        self.assertEqual(len(family_rows), 2)
        self.assertTrue(all(r.get("revoked_at") is None for _, r in family_rows))
        unused = [token for token, r in family_rows if not r["used"]]
        self.assertEqual(len(unused), 1)
        successor_access, successor_refresh = row["successor"]
        self.assertIn(successor_refresh, unused)

    def test_server_401_triggers_one_refresh_and_retry(self) -> None:
        s.login(self.client, self.mock.url, user_id=1)
        before_access = s.read_session(self.client_app.app, self.client)[constants.SESSION_ACCESS_TOKEN_KEY]
        self.mock.state.revoke_access_only()
        before_refresh = len(s.token_requests(self.mock.state, "refresh_token"))
        before_profile = len(s.account_requests(self.mock.state))

        response = self.client.get("/protected")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(s.token_requests(self.mock.state, "refresh_token")), before_refresh + 1)
        # First profile call was rejected with 401, second one succeeded.
        profiles = s.account_requests(self.mock.state)[before_profile:]
        self.assertEqual(len(profiles), 2)
        after_access = s.read_session(self.client_app.app, self.client)[constants.SESSION_ACCESS_TOKEN_KEY]
        self.assertNotEqual(after_access, before_access)

    def test_server_403_invalid_token_triggers_refresh_and_retry(self) -> None:
        # Mirror utils/session.py: an invalid bearer on /api/account/me is
        # currently answered 403, not 401.
        mock403 = s.start_mock_server(
            config=s.mock_server.MockOAuthConfig(invalid_token_status=403)
        )
        try:
            client_app = s.make_client_app(mock403.url)
            try:
                client = client_app.app.test_client()
                s.login(client, mock403.url, user_id=1)
                mock403.state.revoke_access_only()
                before = len(s.token_requests(mock403.state, "refresh_token"))
                response = client.get("/protected")
                self.assertEqual(response.status_code, 200)
                self.assertEqual(len(s.token_requests(mock403.state, "refresh_token")), before + 1)
            finally:
                client_app.cleanup()
        finally:
            mock403.stop()

    def test_invalid_grant_clears_local_session_and_requires_login(self) -> None:
        s.login(self.client, self.mock.url, user_id=1)
        s.force_token_expiry(self.client_app.app, self.client)
        self.mock.state.revoke_all()
        before = len(s.token_requests(self.mock.state, "refresh_token"))

        response = self.client.get("/protected")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/oidc/authorize", response.headers["Location"])
        self.assertEqual(len(s.token_requests(self.mock.state, "refresh_token")), before + 1)
        data = s.read_session(self.client_app.app, self.client)
        for key in (
            constants.SESSION_UID_KEY,
            constants.SESSION_ACCESS_TOKEN_KEY,
            constants.SESSION_REFRESH_TOKEN_KEY,
        ):
            self.assertNotIn(key, data)
        self.assertIn(constants.SESSION_PENDING_KEY, data)

        # A fresh login still works.
        refreshed = s.login(self.client, self.mock.url, user_id=1)
        self.assertEqual(refreshed.callback_response.status_code, 302)
        self.assertEqual(self.client.get("/protected").status_code, 200)

    def test_invalid_grant_after_server_401_clears_session(self) -> None:
        s.login(self.client, self.mock.url, user_id=1)
        self.mock.state.revoke_all()
        response = self.client.get("/protected")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/oidc/authorize", response.headers["Location"])
        data = s.read_session(self.client_app.app, self.client)
        self.assertNotIn(constants.SESSION_UID_KEY, data)
        self.assertNotIn(constants.SESSION_REFRESH_TOKEN_KEY, data)

    def test_invalid_grant_after_server_403_clears_session(self) -> None:
        mock403 = s.start_mock_server(
            config=s.mock_server.MockOAuthConfig(invalid_token_status=403)
        )
        try:
            client_app = s.make_client_app(mock403.url)
            try:
                client = client_app.app.test_client()
                s.login(client, mock403.url, user_id=1)
                mock403.state.revoke_all()
                response = client.get("/protected")
                self.assertEqual(response.status_code, 302)
                self.assertIn("/oidc/authorize", response.headers["Location"])
                data = s.read_session(client_app.app, client)
                self.assertNotIn(constants.SESSION_UID_KEY, data)
            finally:
                client_app.cleanup()
        finally:
            mock403.stop()

    def test_missing_refresh_token_with_expired_access_requires_login(self) -> None:
        s.login(self.client, self.mock.url, user_id=1)
        data = s.read_session(self.client_app.app, self.client)
        data.pop(constants.SESSION_REFRESH_TOKEN_KEY, None)
        data[constants.SESSION_TOKEN_EXPIRES_AT_KEY] = time.time() - 10
        s.write_session(self.client_app.app, self.client, data)
        response = self.client.get("/protected")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/oidc/authorize", response.headers["Location"])
        session_after = s.read_session(self.client_app.app, self.client)
        self.assertNotIn(constants.SESSION_UID_KEY, session_after)

    def test_transient_refresh_failure_returns_502_and_keeps_session(self) -> None:
        s.login(self.client, self.mock.url, user_id=1)
        s.force_token_expiry(self.client_app.app, self.client)
        before = s.read_session(self.client_app.app, self.client)
        with patch(
            "auth_connect.core.client.request_refresh_token",
            side_effect=OAuthAPIError("token endpoint unreachable"),
        ):
            response = self.client.get("/protected")
        self.assertEqual(response.status_code, 502)
        after = s.read_session(self.client_app.app, self.client)
        self.assertEqual(after[constants.SESSION_UID_KEY], before[constants.SESSION_UID_KEY])
        self.assertEqual(
            after[constants.SESSION_REFRESH_TOKEN_KEY],
            before[constants.SESSION_REFRESH_TOKEN_KEY],
        )


class MfaFlowTests(FlowTestCase):
    def test_require_mfa_defaults_off_and_sends_no_acr_values(self) -> None:
        _, _, params = s.begin_login(self.client)
        self.assertNotIn("acr_values", params)
        result = s.login(self.client, self.mock.url, user_id=2)
        self.assertEqual(result.callback_response.status_code, 302)
        payload = self.client.get("/protected").get_json()
        self.assertIsNone(payload["acr"])
        self.assertEqual(payload["amr"], ["pwd"])

    def test_require_mfa_sends_acr_values_and_parses_acr_amr(self) -> None:
        self.client_app.cleanup()
        self.client_app = s.make_client_app(
            self.mock.url, client={"require_mfa": True}
        )
        self.client = self.client_app.app.test_client()
        _, _, params = s.begin_login(self.client)
        self.assertEqual(params["acr_values"], MFA_ACR)
        result = s.login(self.client, self.mock.url, user_id=1)
        self.assertEqual(result.callback_response.status_code, 302)

        response = self.client.get("/protected")
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertEqual(payload["acr"], MFA_ACR)
        self.assertIn("otp", payload["amr"])

        # Accessors return the same values for view code.
        debug = self.client.get("/acr-debug").get_json()
        self.assertEqual(debug["acr"], MFA_ACR)
        self.assertEqual(debug["amr"], payload["amr"])

    def test_require_mfa_rejects_user_without_second_factor(self) -> None:
        self.client_app.cleanup()
        self.client_app = s.make_client_app(
            self.mock.url, client={"require_mfa": True}
        )
        self.client = self.client_app.app.test_client()
        _, authorize_url, _ = s.begin_login(self.client)
        authorize_response = s.authorize_at_mock(authorize_url, user_id=2)
        self.assertEqual(authorize_response.status_code, 302)
        callback_url = authorize_response.headers["Location"]
        self.assertIn("error=unmet_authentication_requirements", callback_url)
        before = len(s.token_requests(self.mock.state))
        response = self.client.get(
            s.callback_path_from(callback_url), headers={"Accept": "application/json"}
        )
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.get_json()["code"], "unmet_authentication_requirements")
        self.assertEqual(len(s.token_requests(self.mock.state)), before)
        self.assert_no_login_session()

    def test_require_mfa_fails_closed_when_server_ignores_acr_values(self) -> None:
        # Simulates the current auth backend, which declares acr_values_supported
        # but ignores the request: it returns a level-1 token for an MFA user.
        ignoring_mock = s.start_mock_server(
            config=s.mock_server.MockOAuthConfig(ignore_acr_values=True)
        )
        try:
            client_app = s.make_client_app(
                ignoring_mock.url, client={"require_mfa": True}
            )
            try:
                client = client_app.app.test_client()
                _, authorize_url, params = s.begin_login(client)
                self.assertEqual(params["acr_values"], MFA_ACR)
                authorize_response = s.authorize_at_mock(authorize_url, user_id=1)
                self.assertEqual(authorize_response.status_code, 302)
                callback_url = authorize_response.headers["Location"]
                before_profile = len(s.account_requests(ignoring_mock.state))
                response = client.get(
                    s.callback_path_from(callback_url),
                    headers={"Accept": "application/json"},
                )
                self.assertEqual(response.status_code, 403)
                self.assertEqual(
                    response.get_json()["code"], "unmet_authentication_requirements"
                )
                data = s.read_session(client_app.app, client)
                self.assertNotIn(constants.SESSION_UID_KEY, data)
                # Rejected before any profile call or session write.
                self.assertEqual(
                    len(s.account_requests(ignoring_mock.state)), before_profile
                )
            finally:
                client_app.cleanup()
        finally:
            ignoring_mock.stop()

    def test_custom_acr_values_forwarded_without_mfa_requirement(self) -> None:
        self.client_app.cleanup()
        self.client_app = s.make_client_app(
            self.mock.url, client={"acr_values": ["urn:example:loa2"]}
        )
        self.client = self.client_app.app.test_client()
        _, _, params = s.begin_login(self.client)
        self.assertEqual(params["acr_values"], "urn:example:loa2")
        result = s.login(self.client, self.mock.url, user_id=1)
        self.assertEqual(result.callback_response.status_code, 302)
        payload = self.client.get("/protected").get_json()
        self.assertIsNone(payload["acr"])

    def test_require_mfa_appends_mfa_to_configured_acr_values(self) -> None:
        self.client_app.cleanup()
        self.client_app = s.make_client_app(
            self.mock.url,
            client={"require_mfa": True, "acr_values": ["urn:example:loa2"]},
        )
        self.client = self.client_app.app.test_client()
        _, _, params = s.begin_login(self.client)
        self.assertEqual(params["acr_values"], "urn:example:loa2 " + MFA_ACR)
        result = s.login(self.client, self.mock.url, user_id=1)
        self.assertEqual(result.callback_response.status_code, 302)

    def test_enabling_require_mfa_invalidates_non_mfa_session(self) -> None:
        # Log in under require_mfa=false (level-1 session).
        s.login(self.client, self.mock.url, user_id=2)
        cookie = s.session_cookie_value(self.client)
        self.assertIsNone(
            s.read_session(self.client_app.app, self.client).get(constants.SESSION_ACR_KEY)
        )

        strict_app = s.make_client_app(self.mock.url, client={"require_mfa": True})
        try:
            strict_client = strict_app.app.test_client()
            strict_client.set_cookie("session", cookie)
            response = strict_client.get("/protected")
            self.assertEqual(response.status_code, 302)
            self.assertIn("/oidc/authorize", response.headers["Location"])
            response_params = s.query_dict(response.headers["Location"])
            self.assertEqual(response_params["acr_values"], MFA_ACR)
        finally:
            strict_app.cleanup()

    def test_mfa_user_without_acr_request_gets_level_one_claims(self) -> None:
        # MFA is not fabricated just because the user has a second factor.
        result = s.login(self.client, self.mock.url, user_id=1)
        self.assertEqual(result.callback_response.status_code, 302)
        payload = self.client.get("/protected").get_json()
        self.assertIsNone(payload["acr"])
        self.assertEqual(payload["amr"], ["pwd"])

    def test_require_mfa_session_context_survives_refresh(self) -> None:
        self.client_app.cleanup()
        self.client_app = s.make_client_app(self.mock.url, client={"require_mfa": True})
        self.client = self.client_app.app.test_client()
        s.login(self.client, self.mock.url, user_id=1)
        s.force_token_expiry(self.client_app.app, self.client)
        before = len(s.token_requests(self.mock.state, "refresh_token"))
        response = self.client.get("/protected")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(s.token_requests(self.mock.state, "refresh_token")), before + 1)
        payload = response.get_json()
        self.assertEqual(payload["acr"], MFA_ACR)
        self.assertIn("otp", payload["amr"])


class ApiSurfaceTests(FlowTestCase):
    def test_v1_bearer_admin_helpers_are_removed(self) -> None:
        removed = (
            "get_user_by_id",
            "get_user_by_id_with_token",
            "get_user_by_name",
            "get_users",
            "get_group_by_id",
            "get_groups",
            "get_users_in_group",
            "add_group",
        )
        for name in removed:
            self.assertFalse(hasattr(oauth, name), name)
            with self.assertRaises(AttributeError) as ctx:
                getattr(oauth, name)
            self.assertIn("removed", str(ctx.exception))
            self.assertIn("O3-A", str(ctx.exception))
            self.assertNotIn(name, oauth.__all__)
        for name in (
            "init_app",
            "requires_login",
            "requires_admin",
            "get_user",
            "get_uid",
            "get_acr",
            "get_amr",
            "clear_user",
        ):
            self.assertTrue(hasattr(oauth, name), name)

    def test_admin_check_only_calls_account_me(self) -> None:
        s.login(self.client, self.mock.url, user_id=1)
        before = len(self.mock.state.request_log)
        self.assertEqual(self.client.get("/admin").status_code, 200)
        new_entries = self.mock.state.request_log[before:]
        self.assertTrue(new_entries)
        self.assertEqual({e["path"] for e in new_entries}, {"/api/account/me"})

    def test_mock_has_no_legacy_or_bearer_admin_endpoints(self) -> None:
        for method, path in (
            ("GET", "/oauth/connect"),
            ("POST", "/api/oauth/token"),
            ("GET", "/api/admin/users"),
            ("GET", "/api/admin/groups"),
        ):
            response = requests.request(
                method, self.mock.url + path, allow_redirects=False, timeout=10
            )
            self.assertEqual(response.status_code, 404, (method, path))

    def test_userinfo_is_standard_claims_without_groups_and_bearer_only(self) -> None:
        s.login(self.client, self.mock.url, user_id=1)
        token = s.read_session(self.client_app.app, self.client)[
            constants.SESSION_ACCESS_TOKEN_KEY
        ]
        response = requests.get(
            self.mock.url + "/oidc/userinfo",
            headers={"Authorization": "Bearer " + token},
            allow_redirects=False,
            timeout=10,
        )
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(body["sub"], "1")
        self.assertEqual(body["email"], "admin@mock.local")
        self.assertNotIn("groups", body)

        query_only = requests.get(
            self.mock.url + "/oidc/userinfo",
            params={"oauth_token": token},
            allow_redirects=False,
            timeout=10,
        )
        self.assertEqual(query_only.status_code, 401)

    def test_init_app_only_registers_callback_route(self) -> None:
        rules = {rule.rule for rule in self.client_app.app.url_map.iter_rules()}
        self.assertIn("/oauth-callback", rules)
        for legacy in (
            "/account/profile",
            "/admin/users/<int:uid>",
            "/admin/groups/<int:gid>",
        ):
            self.assertNotIn(legacy, rules)
        self.assertIn("OAUTH", self.client_app.app.config)


if __name__ == "__main__":
    unittest.main()
