"""Shared constants for the auth_connect OIDC client (v2)."""

# Flask integration keys.
CONFIG_KEY = "OAUTH"
RUNTIME_EXTENSION_KEY = "auth_connect"
REQUEST_USER_KEY = "oauth_user"

# Group name that grants administrator access (ABI with the auth server).
ADMIN_GROUP_NAME = "admin"

# REFEDS MFA authentication context. The only acr value the auth server supports.
MFA_ACR = "https://refeds.org/profile/mfa"

# Flask session keys. The first two keep the names used by auth_connect v1.
SESSION_UID_KEY = "uid"
SESSION_ACCESS_TOKEN_KEY = "access_token"
SESSION_REFRESH_TOKEN_KEY = "refresh_token"
SESSION_TOKEN_EXPIRES_AT_KEY = "token_expires_at"
SESSION_TOKEN_SCOPE_KEY = "token_scope"
SESSION_ACR_KEY = "auth_acr"
SESSION_AMR_KEY = "auth_amr"
SESSION_PENDING_KEY = "oauth_pending"

# OIDC endpoint defaults (paths relative to server.url).
DEFAULT_AUTHORIZE_ENDPOINT = "/oidc/authorize"
DEFAULT_TOKEN_ENDPOINT = "/oidc/token"
DEFAULT_PROFILE_API = "/api/account/me"
DEFAULT_JWKS_URI = "/.well-known/jwks"
DEFAULT_SCOPE = "openid profile email"

# Refresh / expiry defaults.
DEFAULT_TIMEOUT_SECONDS = 10.0
DEFAULT_REFRESH_LEEWAY_SECONDS = 30.0
DEFAULT_REFRESH_CACHE_SECONDS = 30.0
DEFAULT_PENDING_TTL_SECONDS = 600.0
DEFAULT_ACCESS_TTL_SECONDS = 300.0
JWKS_CACHE_SECONDS = 300.0
ID_TOKEN_LEEWAY_SECONDS = 30.0

# Bounds for the process-local single-flight refresh bookkeeping.
MAX_REFRESH_CACHE_ENTRIES = 256
MAX_REFRESH_LOCKS = 1024

# JSON error payload keys.
ERROR_KEY_MSG = "msg"
ERROR_KEY_DETAIL = "detail"
ERROR_KEY_CODE = "code"
ERROR_KEY_REDIRECT_URL = "redirect_url"

# Config keys that only existed in auth_connect v1. Their presence fails fast:
# silently ignoring them would leave a downstream pointing at retired endpoints
# (/oauth/connect, /api/oauth/token, bearer admin APIs) or an old shared client.
LEGACY_SERVER_CONFIG_KEYS = frozenset(
    {
        "connect_page",
        "token_api",
        "admin_users_api",
        "admin_user_by_name_api",
        "admin_groups_api",
        "profile_page",
        "admin_user_page",
        "admin_group_page",
        "logout_page",
    }
)
LEGACY_CLIENT_CONFIG_KEYS = frozenset(
    {
        "profile_path",
        "admin_user_path",
        "admin_group_path",
    }
)
