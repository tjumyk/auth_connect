"""Optional Pydantic v2 schemas for the OIDC client contracts.

Pydantic is an optional dependency: the library validates and serializes the
same fields by hand when it is absent (see ``validation.py``/``parsers.py``).
The schemas only ever describe the *current* auth_connect v2 contract; retired
v1 payloads (token exchange with a query-string secret, bearer admin APIs) are
intentionally not represented.
"""

from __future__ import annotations

from typing import Any, Literal

try:
    from pydantic import BaseModel, ConfigDict, Field, StrictInt  # type: ignore[reportMissingImports]

    HAS_PYDANTIC = True
except ImportError:  # pragma: no cover - exercised when optional dependency missing
    BaseModel = object  # type: ignore[assignment,misc]
    ConfigDict = None  # type: ignore[assignment]
    Field = None  # type: ignore[assignment]
    StrictInt = int  # type: ignore[assignment,misc]
    HAS_PYDANTIC = False


if HAS_PYDANTIC:
    class TokenExchangeRequest(BaseModel):
        """Outbound form body for ``grant_type=authorization_code`` (DS-02)."""

        model_config = ConfigDict(extra="ignore")

        grant_type: Literal["authorization_code"]
        client_id: int
        client_secret: str = Field(min_length=1)
        redirect_uri: str
        code: str = Field(min_length=1)
        code_verifier: str | None = None


    class RefreshTokenRequest(BaseModel):
        """Outbound form body for ``grant_type=refresh_token`` (DS-02)."""

        model_config = ConfigDict(extra="ignore")

        grant_type: Literal["refresh_token"]
        client_id: int
        client_secret: str = Field(min_length=1)
        refresh_token: str = Field(min_length=1)


    class TokenResponse(BaseModel):
        """Inbound OIDC token response."""

        model_config = ConfigDict(extra="ignore")

        access_token: str = Field(min_length=1)
        token_type: str = "Bearer"
        expires_in: StrictInt | None = Field(default=None, ge=1)
        refresh_token: str | None = None
        id_token: str | None = None
        scope: str | None = None


    class GroupPayload(BaseModel):
        """Normalized group payload from the account API."""

        model_config = ConfigDict(extra="ignore")

        id: StrictInt
        name: str
        description: str | None = None


    class UserPayload(BaseModel):
        """Normalized user payload from the account API."""

        model_config = ConfigDict(extra="ignore")

        id: StrictInt
        name: str
        email: str
        nickname: str | None = None
        avatar: str | None = None
        groups: list[GroupPayload] = Field(default_factory=list)
        group_ids: list[int] = Field(default_factory=list)


    class ErrorPayload(BaseModel):
        """Structured error payload returned to clients."""

        model_config = ConfigDict(extra="ignore")

        msg: str
        detail: Any | None = None
        code: str | None = None
        retry_after: str | None = None
        redirect_url: str | None = None


    class OAuthClientConfigPayload(BaseModel):
        """Client-side OIDC configuration (normalized)."""

        model_config = ConfigDict(extra="forbid")

        id: int
        secret: str = Field(min_length=1)
        url: str
        callback_path: str
        scope: str
        pkce: bool
        require_mfa: bool
        acr_values: list[str]
        refresh_leeway_seconds: float
        refresh_cache_seconds: float
        pending_ttl_seconds: float


    class OAuthServerConfigPayload(BaseModel):
        """Server-side OIDC configuration (normalized)."""

        model_config = ConfigDict(extra="forbid")

        url: str
        issuer: str
        authorize_endpoint: str
        token_endpoint: str
        profile_api: str
        jwks_uri: str
        timeout_seconds: float


    class OAuthConfigPayload(BaseModel):
        """Top-level oauth config payload loaded from JSON (normalized).

        ``server``/``client`` are optional only for the minimal disabled form
        (``{"enabled": false}``); when ``enabled`` is true the normalizer
        always populates both.
        """

        model_config = ConfigDict(extra="forbid")

        enabled: bool
        whitelist: list[str]
        resolve_real_ip: bool
        server: OAuthServerConfigPayload | None = None
        client: OAuthClientConfigPayload | None = None

else:
    TokenExchangeRequest = None
    RefreshTokenRequest = None
    TokenResponse = None
    GroupPayload = None
    UserPayload = None
    ErrorPayload = None
    OAuthClientConfigPayload = None
    OAuthServerConfigPayload = None
    OAuthConfigPayload = None
