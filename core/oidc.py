"""OIDC helpers: PKCE, ID token verification, acr/amr parsing (D2-2)."""

from __future__ import annotations

import base64
import hashlib
import secrets
import threading
import time
from typing import Any

import requests

from .constants import ID_TOKEN_LEEWAY_SECONDS, JWKS_CACHE_SECONDS, MFA_ACR
from .exceptions import OAuthAPIError, OAuthConfigError, OAuthResultError

try:  # PyJWT[crypto] is a declared dependency; fail with a clear message if absent.
    import jwt
except ImportError:  # pragma: no cover - only when requirements were not installed
    jwt = None  # type: ignore[assignment]


def b64url_sha256(value: str) -> str:
    """SHA-256 of ``value`` as unpadded base64url (PKCE S256 / at_hash helpers)."""
    digest = hashlib.sha256(value.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def pkce_challenge(verifier: str) -> str:
    """S256 code challenge for a code verifier."""
    return b64url_sha256(verifier)


def generate_pkce_pair() -> tuple[str, str]:
    """Return ``(code_verifier, code_challenge)`` for PKCE S256.

    ``secrets.token_urlsafe(64)`` yields 86 URL-safe characters, inside RFC 7636's
    43..128 range. Only S256 is ever sent (O4: plain is not accepted).
    """
    verifier = secrets.token_urlsafe(64)
    return verifier, pkce_challenge(verifier)


def mfa_satisfied(claims: dict[str, Any] | None) -> bool:
    """Whether an ID token proves a completed second factor.

    The auth server answers our REFEDS MFA request with ``acr`` set to
    ``https://refeds.org/profile/mfa`` only after a real level-2 session. RFC
    8176's ``mfa`` amr value is accepted as an equivalent proof. A bare ``otp``
    is NOT accepted: outside this server it can denote a single-factor login.
    """
    if not isinstance(claims, dict):
        return False
    acr = claims.get("acr")
    if isinstance(acr, str) and acr == MFA_ACR:
        return True
    amr = claims.get("amr")
    return isinstance(amr, list) and "mfa" in amr


def _at_hash(access_token: str) -> str:
    digest = hashlib.sha256(access_token.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest[:16]).rstrip(b"=").decode("ascii")


class IdTokenVerifier:
    """Verify RS256 ID tokens against the auth server's JWKS and validate claims.

    Verification is deliberately fail-closed: the token must be signed by an
    RS256 key published at ``server.url + server.jwks_uri``, and its ``iss``,
    ``aud``, ``exp``, ``iat``, ``nonce`` and (when present) ``at_hash`` must
    match this request. ``alg`` is pinned to RS256; ``none`` and HMAC tokens are
    rejected before any key lookup.
    """

    def __init__(self, config: dict[str, Any]) -> None:
        if jwt is None:
            raise OAuthConfigError(
                "auth_connect v2 requires PyJWT[crypto] for ID token verification; "
                "install requirements.txt"
            )
        server = config["server"]
        self._issuer = server["issuer"]
        self._client_id = config["client"]["id"]
        self._jwks_url = server["url"] + server["jwks_uri"]
        self._timeout = server["timeout_seconds"]
        self._lock = threading.Lock()
        self._jwks: dict[str, Any] | None = None
        self._jwks_expires_at = 0.0

    def _fetch_jwks(self) -> dict[str, Any]:
        try:
            response = requests.get(
                self._jwks_url,
                headers={"Accept": "application/json"},
                timeout=self._timeout,
                allow_redirects=False,
            )
        except requests.RequestException as exc:
            raise OAuthAPIError("failed to fetch OIDC JWKS") from exc
        if response.status_code != 200:
            raise OAuthAPIError(
                "failed to fetch OIDC JWKS (status %d)" % response.status_code
            )
        try:
            data = response.json()
        except ValueError as exc:
            raise OAuthAPIError("OIDC JWKS response is not JSON") from exc
        if not isinstance(data, dict) or not isinstance(data.get("keys"), list) or not data["keys"]:
            raise OAuthAPIError("OIDC JWKS response has no keys")
        return data

    def _get_jwks(self, *, force: bool = False) -> dict[str, Any]:
        now = time.monotonic()
        with self._lock:
            if not force and self._jwks is not None and now < self._jwks_expires_at:
                return self._jwks
            jwks = self._fetch_jwks()
            self._jwks = jwks
            self._jwks_expires_at = now + JWKS_CACHE_SECONDS
            return jwks

    @staticmethod
    def _select_key(jwks: dict[str, Any], kid: str | None) -> Any:
        try:
            key_set = jwt.PyJWKSet.from_dict(jwks)
        except Exception:
            return None
        if kid is not None:
            try:
                return key_set[kid]
            except KeyError:
                return None
        if len(key_set.keys) == 1:
            return key_set.keys[0]
        return None

    def verify(self, id_token: str, *, nonce: str,
               access_token: str) -> dict[str, Any]:
        """Validate ``id_token`` for this client/nonce and return its claims."""
        if not isinstance(id_token, str) or not id_token:
            raise OAuthResultError("id_token is missing or empty")
        try:
            header = jwt.get_unverified_header(id_token)
        except jwt.InvalidTokenError as exc:
            raise OAuthResultError("malformed id_token", detail=str(exc)) from exc
        if not isinstance(header, dict) or header.get("alg") != "RS256":
            raise OAuthResultError("unsupported id_token signing algorithm")
        kid = header.get("kid")
        if kid is not None and not isinstance(kid, str):
            raise OAuthResultError("malformed id_token header")

        key = self._select_key(self._get_jwks(), kid)
        if key is None and kid:
            # Key rotation: refetch once before giving up.
            key = self._select_key(self._get_jwks(force=True), kid)
        if key is None:
            raise OAuthResultError("id_token signing key is not published in JWKS")

        try:
            claims = jwt.decode(
                id_token,
                key.key,
                algorithms=["RS256"],
                audience=str(self._client_id),
                issuer=self._issuer,
                leeway=ID_TOKEN_LEEWAY_SECONDS,
                options={"require": ["iss", "sub", "aud", "exp", "iat"]},
            )
        except jwt.ExpiredSignatureError as exc:
            raise OAuthResultError("id_token has expired") from exc
        except jwt.InvalidTokenError as exc:
            raise OAuthResultError("id_token validation failed", detail=str(exc)) from exc
        if not isinstance(claims, dict):
            raise OAuthResultError("id_token payload is not an object")

        subject = claims.get("sub")
        if not isinstance(subject, str) or not subject:
            raise OAuthResultError("id_token sub is missing")

        if not isinstance(nonce, str) or not nonce:
            raise OAuthResultError("login nonce is missing")
        token_nonce = claims.get("nonce")
        if not isinstance(token_nonce, str) or not secrets.compare_digest(token_nonce, nonce):
            raise OAuthResultError("id_token nonce does not match this login")

        token_at_hash = claims.get("at_hash")
        if token_at_hash is not None:
            if not isinstance(token_at_hash, str) or not secrets.compare_digest(
                token_at_hash, _at_hash(access_token)
            ):
                raise OAuthResultError("id_token at_hash does not match the access token")

        acr = claims.get("acr")
        if acr is not None and not isinstance(acr, str):
            raise OAuthResultError("id_token acr must be a string")
        amr_raw = claims.get("amr", [])
        if not isinstance(amr_raw, list) or any(
            not isinstance(item, str) or not item for item in amr_raw
        ):
            raise OAuthResultError("id_token amr must be an array of strings")
        auth_time = claims.get("auth_time")
        if auth_time is not None and (isinstance(auth_time, bool) or not isinstance(auth_time, int)):
            raise OAuthResultError("id_token auth_time must be an integer")

        normalized = dict(claims)
        normalized["acr"] = acr
        normalized["amr"] = list(amr_raw)
        return normalized
