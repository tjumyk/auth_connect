"""Public API of auth_connect v2.

The implementation lives under ``core/``; this module is the stable import
surface. v2 is a deliberate breaking release: it speaks OIDC authorization code
(with optional S256 PKCE) against ``/oidc/authorize`` + ``/oidc/token``, reads
the profile from ``/api/account/me`` with ``Authorization: Bearer``, and keeps
refreshed tokens in the Flask session. The v1 token-exchanging and bearer admin
helpers are gone; see the README "Migrating from v1" section.
"""

from __future__ import annotations

try:  # pragma: no cover - package import
    from .core.config import load_oauth_config
    from .core.exceptions import (
        OAuthAPIError,
        OAuthConfigError,
        OAuthConfigMissingError,
        OAuthError,
        OAuthRequestError,
        OAuthRequired,
        OAuthResultError,
        OAuthStateError,
        OAuthTokenError,
    )
    from .core.flask_integration import (
        clear_user,
        get_acr,
        get_amr,
        get_uid,
        get_user,
        init_app,
        is_oauth_skipped,
        _is_oauth_skipped,
        requires_admin,
        requires_login,
    )
    from .core.models import Group, User
except ImportError:  # pragma: no cover - direct module import fallback
    from core.config import load_oauth_config  # type: ignore
    from core.exceptions import (  # type: ignore
        OAuthAPIError,
        OAuthConfigError,
        OAuthConfigMissingError,
        OAuthError,
        OAuthRequestError,
        OAuthRequired,
        OAuthResultError,
        OAuthStateError,
        OAuthTokenError,
    )
    from core.flask_integration import (  # type: ignore
        clear_user,
        get_acr,
        get_amr,
        get_uid,
        get_user,
        init_app,
        is_oauth_skipped,
        _is_oauth_skipped,
        requires_admin,
        requires_login,
    )
    from core.models import Group, User  # type: ignore

# v1 names that downstreams may still import. O3-A moved management to the
# central auth UI (the admin APIs are session-only and reject downstream bearer
# tokens), so these helpers are intentionally absent in v2. Accessing one fails
# with an explicit migration message rather than a generic AttributeError.
_REMOVED_V1_ADMIN_HELPERS = frozenset(
    {
        "get_user_by_id",
        "get_user_by_id_with_token",
        "get_user_by_name",
        "get_users",
        "get_group_by_id",
        "get_groups",
        "get_users_in_group",
        "add_group",
    }
)

__all__ = [
    "OAuthError",
    "OAuthRequired",
    "OAuthRequestError",
    "OAuthAPIError",
    "OAuthResultError",
    "OAuthConfigError",
    "OAuthConfigMissingError",
    "OAuthStateError",
    "OAuthTokenError",
    "User",
    "Group",
    "requires_login",
    "requires_admin",
    "get_uid",
    "get_user",
    "get_acr",
    "get_amr",
    "is_oauth_skipped",
    "_is_oauth_skipped",
    "clear_user",
    "init_app",
    "load_oauth_config",
]


def __getattr__(name: str):
    if name in _REMOVED_V1_ADMIN_HELPERS:
        raise AttributeError(
            "auth_connect v2 removed %r: management APIs are session-only "
            "(O3-A). Remove the call and manage users/groups in the central "
            "auth UI; the new SDK only reads profile/groups from "
            "/api/account/me." % name
        )
    raise AttributeError("module %r has no attribute %r" % (__name__, name))
