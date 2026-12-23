"""Unit tests for PKCE, ID token verification, parsing and path safety."""

from __future__ import annotations

import base64
import hashlib
import json
import time
import unittest

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

import _support as s
from auth_connect.core.config import normalize_oauth_config
from auth_connect.core.exceptions import (
    OAuthAPIError,
    OAuthRequestError,
    OAuthResultError,
    OAuthTokenError,
)
from auth_connect.core.flask_integration import _sanitize_local_path
from auth_connect.core.oidc import (
    IdTokenVerifier,
    generate_pkce_pair,
    mfa_satisfied,
    pkce_challenge,
)
from auth_connect.core.parsers import (
    parse_response_error,
    parse_token_error,
    parse_token_response,
    parse_user,
)

MFA_ACR = "https://refeds.org/profile/mfa"
ISS = "http://mock-auth.example"
CLIENT_ID = 101


def _make_rsa_key() -> object:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _jwks_for(key: object, kid: str) -> dict:
    jwk = jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key(), as_dict=True)
    jwk.update({"kid": kid, "use": "sig", "alg": "RS256"})
    return {"keys": [jwk]}


def _at_hash(access_token: str) -> str:
    digest = hashlib.sha256(access_token.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest[:16]).rstrip(b"=").decode("ascii")


def _b64json(value: dict) -> str:
    raw = json.dumps(value, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


class _FakeResponse:
    def __init__(self, status_code: int, payload=None, text: str = "",
                 headers: dict[str, str] | None = None) -> None:
        self.status_code = status_code
        self._payload = payload
        self.text = text
        self.headers = headers or {}

    def json(self):
        if self._payload is None:
            raise ValueError("not json")
        return self._payload


class PkceTests(unittest.TestCase):
    def test_rfc7636_known_vector(self) -> None:
        verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        self.assertEqual(
            pkce_challenge(verifier), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        )

    def test_generated_pairs_are_s256_and_random(self) -> None:
        verifier_a, challenge_a = generate_pkce_pair()
        verifier_b, challenge_b = generate_pkce_pair()
        self.assertNotEqual(verifier_a, verifier_b)
        self.assertGreaterEqual(len(verifier_a), 43)
        self.assertLessEqual(len(verifier_a), 128)
        self.assertEqual(challenge_a, pkce_challenge(verifier_a))
        self.assertNotIn("=", challenge_a)
        self.assertNotEqual(challenge_a, challenge_b)


class MfaSatisfiedTests(unittest.TestCase):
    def test_refeds_acr_proves_mfa(self) -> None:
        self.assertTrue(mfa_satisfied({"acr": MFA_ACR, "amr": ["pwd", "otp"]}))

    def test_rfc8176_mfa_amr_proves_mfa(self) -> None:
        self.assertTrue(mfa_satisfied({"amr": ["pwd", "mfa"]}))

    def test_bare_otp_and_password_only_do_not_prove_mfa(self) -> None:
        self.assertFalse(mfa_satisfied({"amr": ["pwd", "otp"]}))
        self.assertFalse(mfa_satisfied({"amr": ["pwd"]}))
        self.assertFalse(mfa_satisfied({}))
        self.assertFalse(mfa_satisfied(None))


class IdTokenVerifierTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.config = normalize_oauth_config(s.build_config(ISS))
        cls.key = _make_rsa_key()
        cls.jwks = _jwks_for(cls.key, "k1")

    def setUp(self) -> None:
        self.verifier = IdTokenVerifier(self.config)
        self.verifier._fetch_jwks = lambda: self.jwks  # type: ignore[method-assign]

    def sign(self, key=None, kid: str = "k1", **overrides) -> str:
        now = int(time.time())
        claims = {
            "iss": ISS,
            "sub": "1",
            "aud": str(CLIENT_ID),
            "exp": now + 60,
            "iat": now,
            "nonce": "nonce-1",
            "amr": ["pwd", "otp"],
            "acr": MFA_ACR,
            "at_hash": _at_hash("access-1"),
        }
        claims.update(overrides)
        claims = {k: v for k, v in claims.items() if v is not None}
        return jwt.encode(claims, key or self.key, algorithm="RS256", headers={"kid": kid})

    def verify(self, token: str, nonce: str = "nonce-1") -> dict:
        return self.verifier.verify(token, nonce=nonce, access_token="access-1")

    def test_valid_token_returns_claims_with_acr_amr(self) -> None:
        claims = self.verify(self.sign())
        self.assertEqual(claims["sub"], "1")
        self.assertEqual(claims["acr"], MFA_ACR)
        self.assertEqual(claims["amr"], ["pwd", "otp"])
        self.assertEqual(claims["nonce"], "nonce-1")

    def test_wrong_nonce_rejected(self) -> None:
        with self.assertRaises(OAuthResultError):
            self.verify(self.sign(nonce="other"))

    def test_wrong_audience_rejected(self) -> None:
        with self.assertRaises(OAuthResultError):
            self.verify(self.sign(aud="999"))

    def test_wrong_issuer_rejected(self) -> None:
        with self.assertRaises(OAuthResultError):
            self.verify(self.sign(iss="http://evil.example"))

    def test_expired_token_rejected(self) -> None:
        with self.assertRaises(OAuthResultError):
            self.verify(self.sign(exp=int(time.time()) - 3600))

    def test_missing_required_claims_rejected(self) -> None:
        with self.assertRaises(OAuthResultError):
            self.verify(self.sign(iat=None))
        with self.assertRaises(OAuthResultError):
            self.verify(self.sign(sub=None))

    def test_tampered_signature_rejected(self) -> None:
        token = self.sign()
        parts = token.split(".")
        signature = parts[2]
        flipped = ("A" if signature[0] != "A" else "B") + signature[1:]
        with self.assertRaises(OAuthResultError):
            self.verify(".".join(parts[:2] + [flipped]))

    def test_alg_none_and_hmac_tokens_rejected_before_key_lookup(self) -> None:
        now = int(time.time())
        payload = {
            "iss": ISS, "sub": "1", "aud": str(CLIENT_ID),
            "exp": now + 60, "iat": now, "nonce": "nonce-1",
        }
        none_token = _b64json({"alg": "none", "typ": "JWT"}) + "." + _b64json(payload) + "."
        with self.assertRaises(OAuthResultError):
            self.verify(none_token)
        hmac_token = jwt.encode(payload, "s" * 32, algorithm="HS256")
        with self.assertRaises(OAuthResultError):
            self.verify(hmac_token)

    def test_wrong_at_hash_rejected(self) -> None:
        with self.assertRaises(OAuthResultError):
            self.verify(self.sign(at_hash=_at_hash("some-other-access-token")))

    def test_bad_amr_type_rejected(self) -> None:
        with self.assertRaises(OAuthResultError):
            self.verify(self.sign(amr="otp"))

    def test_unknown_kid_refetches_jwks_once_for_key_rotation(self) -> None:
        rotated_key = _make_rsa_key()
        rotated_jwks = _jwks_for(rotated_key, "k2")
        calls = {"count": 0}

        def fetch() -> dict:
            calls["count"] += 1
            return rotated_jwks if calls["count"] > 1 else self.jwks

        self.verifier._fetch_jwks = fetch  # type: ignore[method-assign]
        token = self.sign(key=rotated_key, kid="k2")
        claims = self.verify(token)
        self.assertEqual(claims["sub"], "1")
        self.assertEqual(calls["count"], 2)

        # Same unknown kid when the rotated JWKS still lacks it -> rejected.
        other_key = _make_rsa_key()
        with self.assertRaises(OAuthResultError):
            self.verify(self.sign(key=other_key, kid="k9"))

    def test_missing_token_rejected(self) -> None:
        with self.assertRaises(OAuthResultError):
            self.verifier.verify(None, nonce="nonce-1", access_token="access-1")


class TokenParsingTests(unittest.TestCase):
    def test_valid_token_response_normalized(self) -> None:
        parsed = parse_token_response({
            "access_token": "a",
            "token_type": "bearer",
            "expires_in": 900,
            "refresh_token": "r",
            "id_token": "i",
            "scope": "openid",
            "extra": "ignored",
        })
        self.assertEqual(parsed["token_type"], "Bearer")
        self.assertEqual(parsed["expires_in"], 900)
        self.assertEqual(parsed["refresh_token"], "r")
        self.assertEqual(parsed["scope"], "openid")

    def test_token_response_defaults(self) -> None:
        parsed = parse_token_response({"access_token": "a"})
        self.assertEqual(parsed["token_type"], "Bearer")
        self.assertIsNone(parsed["expires_in"])
        self.assertIsNone(parsed["refresh_token"])
        self.assertEqual(parsed["scope"], "")

    def test_invalid_token_responses_rejected(self) -> None:
        for payload in (
            {},
            {"access_token": ""},
            {"access_token": "a", "token_type": "mac"},
            {"access_token": "a", "expires_in": 0},
            {"access_token": "a", "expires_in": True},
            {"access_token": "a", "refresh_token": ""},
            {"access_token": "a", "id_token": 5},
            {"access_token": "a", "scope": 5},
            [],
        ):
            with self.assertRaises(OAuthResultError, msg=repr(payload)):
                parse_token_response(payload)

    def test_token_error_parsing(self) -> None:
        error = parse_token_error(_FakeResponse(
            401, {"error": "invalid_client", "error_description": "client authentication failed"}
        ))
        self.assertIsInstance(error, OAuthTokenError)
        self.assertEqual(error.code, "invalid_client")
        self.assertEqual(error.status, 401)

        error = parse_token_error(_FakeResponse(400, {"error": "invalid_grant"}))
        self.assertIsInstance(error, OAuthTokenError)
        self.assertEqual(error.code, "invalid_grant")

        upstream = parse_token_error(_FakeResponse(503, None, "<html>down</html>"))
        self.assertIsInstance(upstream, OAuthAPIError)

    def test_account_error_parsing_keeps_status(self) -> None:
        rejected = parse_response_error(_FakeResponse(403, {"msg": "inactive user", "detail": "x"}))
        self.assertIsInstance(rejected, OAuthRequestError)
        self.assertEqual(rejected.status, 403)
        self.assertEqual(rejected.msg, "inactive user")

        upstream = parse_response_error(_FakeResponse(502, None, "bad gateway"))
        self.assertIsInstance(upstream, OAuthAPIError)

    def test_retry_after_is_captured_and_validated(self) -> None:
        token_error = parse_token_error(_FakeResponse(
            429,
            {"error": "invalid_client", "error_description": "too many attempts"},
            headers={"Retry-After": "42"},
        ))
        self.assertIsInstance(token_error, OAuthTokenError)
        self.assertEqual(token_error.status, 429)
        self.assertEqual(token_error.code, "invalid_client")
        self.assertEqual(token_error.retry_after, "42")

        account_error = parse_response_error(_FakeResponse(
            429, {"msg": "slow down"}, headers={"Retry-After": "7"}
        ))
        self.assertIsInstance(account_error, OAuthRequestError)
        self.assertEqual(account_error.status, 429)
        self.assertEqual(account_error.retry_after, "7")

        # Header injection / arbitrary text must not be propagated.
        for bad in ("42\r\nX-Evil: 1", "", "x" * 200, "not a header value!"):
            errored = parse_token_error(_FakeResponse(
                429, {"error": "invalid_client"}, headers={"Retry-After": bad}
            ))
            self.assertIsNone(errored.retry_after, repr(bad))

    def test_parse_user_with_groups_and_relative_avatar(self) -> None:
        user = parse_user({
            "id": 7,
            "name": "Alice",
            "email": "alice@example.com",
            "nickname": "al",
            "avatar": "/files/a.png",
            "groups": [{"id": 1, "name": "admin", "description": "Admins"}],
        }, "https://auth.example")
        self.assertEqual(user.id, 7)
        self.assertEqual(user.avatar, "https://auth.example/files/a.png")
        self.assertTrue(user.is_admin)
        self.assertEqual(user.groups[0].name, "admin")

    def test_parse_user_rejects_malformed_payloads(self) -> None:
        for payload in (
            {},
            {"id": "1", "name": "A", "email": "a@b"},
            {"id": 1, "name": "", "email": "a@b"},
            {"id": 1, "name": "A", "email": ""},
            {"id": 1, "name": "A", "email": "a@b", "groups": "admin"},
            {"id": 1, "name": "A", "email": "a@b", "groups": [{"id": 1, "name": ""}]},
        ):
            with self.assertRaises(OAuthResultError, msg=repr(payload)):
                parse_user(payload, "https://auth.example")


class LocalPathSafetyTests(unittest.TestCase):
    def test_allows_local_paths(self) -> None:
        self.assertEqual(_sanitize_local_path("/"), "/")
        self.assertEqual(_sanitize_local_path("/protected?tab=1"), "/protected?tab=1")
        self.assertEqual(_sanitize_local_path("/a/b#frag"), "/a/b#frag")

    def test_rejects_offsite_and_odd_paths(self) -> None:
        for value in (
            None,
            "",
            "//evil.example/x",
            "https://evil.example/x",
            "/\\evil.example",
            "/a/../b",
            "/a/%2e%2e/b",
            "/line\nbreak",
            "javascript:alert(1)",
        ):
            result = _sanitize_local_path(value)
            if value == "/a/%2e%2e/b":
                # Encoded dots remain a same-origin path segment; they are not
                # decoded by this function and cannot change the redirect host.
                self.assertEqual(result, value)
            else:
                self.assertEqual(result, "/", repr(value))


if __name__ == "__main__":
    unittest.main()
