"""S-8: the profile user id must match the verified ID token subject."""

from __future__ import annotations

import unittest

import _support as s
from auth_connect.core import constants


class SubjectBindingTests(unittest.TestCase):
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
        self.mock.config.omit_id_token_sub = False
        self.mock.config.id_token_sub_override = None

    def _run_login_callback(self) -> object:
        _, authorize_url, _ = s.begin_login(self.client)
        authorize_response = s.authorize_at_mock(authorize_url, user_id=1)
        self.assertEqual(authorize_response.status_code, 302)
        callback_path = s.callback_path_from(authorize_response.headers["Location"])
        return self.client.get(callback_path, headers={"Accept": "application/json"})

    def _assert_no_login_session(self) -> None:
        data = s.read_session(self.client_app.app, self.client)
        for key in (
            constants.SESSION_UID_KEY,
            constants.SESSION_ACCESS_TOKEN_KEY,
            constants.SESSION_REFRESH_TOKEN_KEY,
        ):
            self.assertNotIn(key, data)

    def test_matching_subject_succeeds(self) -> None:
        result = s.login(self.client, self.mock.url, user_id=1)
        self.assertEqual(result.callback_response.status_code, 302)
        payload = self.client.get("/protected").get_json()
        self.assertEqual(payload["uid"], 1)
        self.assertEqual(payload["user"]["id"], 1)

    def test_mismatched_id_token_subject_rejects_login_without_session(self) -> None:
        self.mock.config.id_token_sub_override = "999"
        response = self._run_login_callback()
        self.assertEqual(response.status_code, 400)
        payload = response.get_json()
        self.assertEqual(payload["code"], "subject_mismatch")
        self.assertIn("subject", payload["msg"])
        self._assert_no_login_session()
        # No login was established; the protected route starts a new login.
        self.assertEqual(self.client.get("/protected").status_code, 302)

    def test_mismatch_preserves_existing_session(self) -> None:
        s.login(self.client, self.mock.url, user_id=1)
        baseline = s.read_session(self.client_app.app, self.client)
        self.mock.config.id_token_sub_override = "999"
        callback_path = s.callback_path_from(
            s.authorize_at_mock(
                s.start_pending_login(self.client_app.app, self.client, self.mock.url),
                user_id=1,
            ).headers["Location"]
        )
        response = self.client.get(
            callback_path, headers={"Accept": "application/json"}
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.get_json()["code"], "subject_mismatch")
        after = s.read_session(self.client_app.app, self.client)
        for key in (
            constants.SESSION_UID_KEY,
            constants.SESSION_ACCESS_TOKEN_KEY,
            constants.SESSION_REFRESH_TOKEN_KEY,
        ):
            self.assertEqual(after.get(key), baseline.get(key), key)
        self.assertEqual(self.client.get("/protected").status_code, 200)

    def test_missing_sub_claim_rejected_before_profile_call(self) -> None:
        self.mock.config.omit_id_token_sub = True
        before_profile = len(s.account_requests(self.mock.state))
        response = self._run_login_callback()
        self.assertEqual(response.status_code, 400)
        self._assert_no_login_session()
        self.assertEqual(len(s.account_requests(self.mock.state)), before_profile)

    def test_empty_sub_claim_rejected_before_profile_call(self) -> None:
        self.mock.config.id_token_sub_override = ""
        before_profile = len(s.account_requests(self.mock.state))
        response = self._run_login_callback()
        self.assertEqual(response.status_code, 400)
        self._assert_no_login_session()
        self.assertEqual(len(s.account_requests(self.mock.state)), before_profile)


if __name__ == "__main__":
    unittest.main()
