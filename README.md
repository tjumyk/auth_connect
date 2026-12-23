# auth_connect (v2)

OIDC client library for Flask applications. It runs the authorization code flow
against the auth server's `/oidc/*` endpoints, keeps tokens in the Flask session,
refreshes them with single-flight concurrency control, and reads the current
user (including groups, for admin checks) from `/api/account/me` with
`Authorization: Bearer`.

This is a breaking release. The v1 `/oauth/connect` + `/api/oauth/token`
protocol and the bearer admin helpers are gone; see [Migrating from v1](#migrating-from-v1).

## Requirements

- Python 3.9+
- Flask
- requests
- `PyJWT[crypto] >= 2.8, < 3` — used to verify ID tokens (RS256) against the auth
  server's JWKS, validate `iss`/`aud`/`exp`/`iat`/`nonce`/`at_hash`, and read
  `acr`/`amr`
- pydantic v2 (optional; enables payload validation/serialization. The same
  fields are validated by hand when it is absent.)

```bash
pip install -r requirements.txt
# optional validation mode:
pip install "pydantic>=2,<3"
```

## Quick start

1. Copy the example config and point it at the auth server:

   ```bash
   cp oauth.config.example.json oauth.config.json
   # Edit oauth.config.json: server.url/issuer, client.id, client.secret, client.url, callback_path
   ```

   `client.id` and `client.secret` must be this application's **own** OIDC client
   (O2-A): do not keep a shared `client_id` or a pre-rotation secret.

2. In the Flask app:

   ```python
   from flask import Flask, jsonify
   from auth_connect import oauth

   app = Flask(__name__)
   app.config["SECRET_KEY"] = "your-secret-key"
   oauth.init_app(app, config_file="oauth.config.json")

   @app.route("/api/me")
   @oauth.requires_login
   def me():
       user = oauth.get_user()
       return jsonify(uid=oauth.get_uid(), user=user.to_dict())
   ```

3. The app must have a Flask session (signed cookie) configured. `init_app`
   registers the callback route (`client.callback_path`). It registers no other
   routes: user/group management lives in the central auth UI (O3-A).

## What happens on login / on each request

**Login** (`requires_login` / `requires_admin` with no session):

1. `auth_connect` generates a random `state` (`secrets.token_urlsafe(32)`), a
   `nonce`, and — when `client.pkce` is enabled (default) — a PKCE verifier and
   its `S256` challenge. State, nonce, verifier, redirect URI and the post-login
   local path are stored in the Flask session.
2. The browser is redirected to `server.url + server.authorize_endpoint` with
   `response_type=code`, `client_id`, `redirect_uri`, `scope`, `state`, `nonce`,
   optional `acr_values`, and optional `code_challenge`/`code_challenge_method=S256`.
   API clients (`Accept: application/json`) receive `401` with `redirect_url`.
3. On the callback (`?code=...&state=...`):
   - `state` must be present and equal the session value (`secrets.compare_digest`),
     and must not have expired (`client.pending_ttl_seconds`). It is consumed
     once. Missing/mismatched/expired state, or a replayed callback, is rejected
     with `400` **before any token exchange**.
   - The authorization code is exchanged at `server.url + server.token_endpoint`
     with `grant_type=authorization_code` in the **POST form body** (DS-02);
     `client_secret` never appears in a URL.
   - The ID token is verified (RS256 via `jwks_uri`; `iss`, `aud`, `exp`, `iat`,
     `nonce`, optional `at_hash`). `acr`/`amr` are parsed from the verified claims.
   - If `client.require_mfa` is true, the claims must prove MFA (see below).
   - The profile is fetched from `server.url + server.profile_api`
     (`/api/account/me`) with `Authorization: Bearer <access_token>` (DS-03). The
     response supplies `id`, `name`, `email`, `nickname`, `avatar` and `groups`.
   - Only after every check passes are `uid`, `access_token`, `refresh_token`,
     `token_expires_at`, `token_scope`, `auth_acr`, `auth_amr` written to the
     session. The browser is redirected to the stored local path (never to a
     URL supplied in the callback query).

**Each request** (`get_user()` / `requires_login` / `requires_admin`):

- `get_user()` calls `/api/account/me` with the Bearer token (the result is
  cached on `flask.g` for the request). Groups come from this call; the SDK
  never calls a bearer admin API.
- If the access token is missing, expired (or within
  `client.refresh_leeway_seconds` of expiry), the SDK refreshes it with
  `grant_type=refresh_token` in the form body.
- If `/api/account/me` rejects the token (`401` **or** `403`, matching the auth
  server's current mapping), one refresh is attempted and the profile call is
  retried once.
- **Only `invalid_grant` clears the local session** (D-8). That code means the
  grant itself is dead (expired/revoked family, password change, full
  revocation, ...), so the SDK clears local tokens and sends the user through
  login again (Q2/N3-A).
- Other refresh/token failures keep the session so a retry can succeed without
  logging everyone out:
  - HTTP `429` (e.g. the token endpoint's client-auth throttle) is surfaced as
    `429` with `Retry-After` (and JSON `retry_after`); the client may retry.
  - `invalid_request`, `unsupported_grant_type`, `invalid_client`, other 4xx
    token errors, 5xx and network failures are surfaced as `502` with the
    upstream `code` preserved. The session/tokens remain in place.
- After a refresh succeeds, a repeated `/api/account/me` `401`/`403` still
  clears the session and requires login: that is the server rejecting the user
  or token, not a transient failure.
- The profile user `id` must equal the verified ID token `sub` (S-8). A mismatch
  rejects the login (`400`, code `subject_mismatch`) before anything is written
  to the session; missing/empty `sub` is rejected while verifying the ID token.
- `require_mfa` is re-checked against the stored `acr`/`amr`; enabling it
  invalidates existing non-MFA sessions.

### Concurrent refresh (single-flight, DS-04)

Refresh tokens are single-use and rotate. If several requests arrive together
with the same expired access token, each would otherwise present the same refresh
token; the server would treat the losers as replay and revoke the whole family.

`RefreshCoordinator` collapses a burst into **one** token-endpoint call: it
locks on the SHA-256 of the old refresh token, refreshes once, and serves the
rotated token set to waiters from a short-lived process-local cache
(`client.refresh_cache_seconds`, default 30s). The old token is never stored in
the cache key, and cache entries are dropped on logout/invalid_grant.

**Multiple workers:** the coordinator is process-local. With several gunicorn
workers and a client-side cookie session, simultaneous requests can still reach
different workers with the same old refresh token. The auth server's 3-second
grace window is the fallback for that case; for strict single-flight across
workers, use sticky sessions (or a shared server-side session store). This is a
known residual limitation, not a claim of distributed locking.

## Config: `oauth.config.json`

Do not commit `oauth.config.json` (it contains a secret); it is listed in
`.gitignore`. See `oauth.config.example.json`.

| Key | Description |
|-----|-------------|
| `enabled` | If `false`, OAuth is skipped; `get_user()` returns `None` in protected routes. Default `true`. A disabled config may be the minimal `{"enabled": false}` (see "Disabled configuration"). |
| `resolve_real_ip` | If `true`, whitelist checks use `X-Real-IP` (behind a trusted proxy). Default `false`. |
| `whitelist` | Client IPs that skip OAuth. Default `[]`. |
| `server.url` | Auth server base URL (`http://` or `https://`), no query/fragment. Required. |
| `server.issuer` | Expected ID-token `iss`. Defaults to `server.url`; set when `SITE.issuer` differs. |
| `server.authorize_endpoint` | Default `/oidc/authorize`. |
| `server.token_endpoint` | Default `/oidc/token`. |
| `server.profile_api` | Default `/api/account/me` (Bearer; includes `groups`). |
| `server.jwks_uri` | Default `/.well-known/jwks`. |
| `server.timeout_seconds` | HTTP timeout for token/profile/JWKS calls. Default `10`. |
| `client.id` | This app's own OIDC client id (positive integer). Required. |
| `client.secret` | This app's own client secret. Required, non-empty; missing/empty fails at `init_app`. |
| `client.url` | Public base URL of this app (`http://`/`https://`), no trailing slash. Required. |
| `client.callback_path` | Path for the OIDC callback, e.g. `/oauth-callback`. Required. |
| `client.scope` | Space-separated scopes; must contain `openid`. Default `openid profile email`. |
| `client.pkce` | Send S256 PKCE. Default `true`; set `false` for providers/test setups that reject PKCE. |
| `client.require_mfa` | Require a verified MFA `acr`/`amr` from the ID token. Default `false`. |
| `client.acr_values` | Requested `acr_values` (string or list). `require_mfa` appends the REFEDS MFA value. Default `[]`. |
| `client.refresh_leeway_seconds` | Refresh proactively when the access token expires within this many seconds. Default `30`. |
| `client.refresh_cache_seconds` | Single-flight result cache TTL. Default `30`. |
| `client.pending_ttl_seconds` | Lifetime of a pending login (`state`/`nonce`). Default `600`. |

Validation is fail-fast (`OAuthConfigError`) at `init_app`: missing/empty client
secret, missing credentials, non-`http(s)` URLs, invalid callback path, scope
without `openid`, unknown keys, or **any v1 key** (`connect_page`, `token_api`,
`admin_users_api`, `profile_path`, `admin_user_path`, `admin_group_path`, ...)
are rejected rather than silently ignored. `server` and `client` are required
when `enabled` is true; if either is supplied in a disabled config, both are
still fully validated (a disabled flag must not hide retired keys or a missing
secret).

### Disabled configuration and `missing_config` (D-4 / S-4)

For local/development/compatibility setups that must boot without a full OAuth
configuration, a **minimal disabled config** is valid:

```json
{"enabled": false}
```

`whitelist` and `resolve_real_ip` are still accepted alongside it. When
disabled:

- `init_app` registers **no callback route** and constructs **no ID-token
  verifier**; no OAuth network calls are made;
- `get_user()` returns `None`, `is_oauth_skipped()` returns `True`, and
  `requires_login` runs the view without authentication (`requires_admin`
  answers `401`);
- an existing full config with `"enabled": false` is also accepted (and
  validated); a config that supplies only one of `server`/`client` is rejected.

`init_app` also accepts a keyword-only `missing_config` policy:

```python
oauth.init_app(app, config_file="oauth.config.json", missing_config="fail")      # default
oauth.init_app(app, config_file="oauth.config.json", missing_config="disabled")  # missing file -> disabled
```

- **`"fail"` (default)** keeps the fail-fast behaviour: a missing config file
  raises `OAuthConfigError` during startup.
- **`"disabled"`** turns only a *missing* config file into a warning plus a
  minimal disabled runtime. Unreadable files, bad JSON, invalid config or v1
  keys still fail fast.

> **Warning:** a disabled runtime **does not authenticate users**:
> `requires_login` views run with `get_user() is None`. `enabled: false` and
> `missing_config="disabled"` are for local development, tests or explicit
> compatibility stubs — never a production posture. Prefer `is_oauth_skipped()`
> in handlers instead of inspecting `server`/`client`, which are `None` in the
> minimal form.

## Decorators and API

- **`@oauth.requires_login`** — ensures a logged-in user. Browsers are redirected
  to the authorize endpoint; JSON clients get `401` with `redirect_url`.
- **`@oauth.requires_admin`** — same, plus the user must be in the group named
  exactly `admin` (case-sensitive) according to `/api/account/me`. Otherwise
  `403 {"msg": "admin required"}`. The admin decision is based on the user's
  groups returned by the profile API (O3-A), not on a bearer admin API call.
- **`oauth.get_user()`** — current `User` (or `None` when OAuth is disabled or
  whitelisted). Refreshes tokens as needed.
- **`oauth.get_uid()`** — current user id from the session, or `None`.
- **`oauth.is_oauth_skipped()`** — `True` when OAuth is inactive for the
  current app/request: `auth_connect` is not initialized on the app, the runtime
  is disabled (`enabled: false` or `missing_config="disabled"`), or the request
  IP is whitelisted (`resolve_real_ip` aware). Takes no arguments.
  `oauth._is_oauth_skipped` is kept as an identical compatibility alias
  (`oauth._is_oauth_skipped is oauth.is_oauth_skipped`). Outside an app context
  it returns `True`.
- **`oauth.get_acr()` / `oauth.get_amr()`** — `acr` string and `amr` list asserted
  by the ID token at login.
- **`oauth.clear_user()`** — removes OAuth tokens, uid, `acr`/`amr` and any
  pending login from the session (use it for logout).
- **`oauth.init_app(app, config_file="oauth.config.json", login_callback=None, *, missing_config="fail")`**
  — load/validate config, bind the callback route (unless disabled).
  `login_callback(user)` is called from `requires_login`/`requires_admin`; a
  non-`None` return value replaces the wrapped view's response.

`User` has: `id`, `name`, `email`, `nickname`, `avatar`, `groups`, `acr`, `amr`
and `is_admin`. `Group` has: `id`, `name`, `description`.

`oauth.load_oauth_config(path)` exposes the validated/normalized config.

### Removed in v2 (O3-A)

Downstream apps must remove calls to these v1 bearer admin helpers:
`get_user_by_id`, `get_user_by_id_with_token`, `get_user_by_name`, `get_users`,
`get_group_by_id`, `get_groups`, `get_users_in_group`, `add_group`. Accessing one
raises an `AttributeError` explaining the migration. The auth server's admin
APIs are session-only, and user/group management belongs to the central auth UI;
the SDK has no bearer admin API.

## MFA (`require_mfa`, `acr_values`, `acr`/`amr`)

Per D2-2:

- `require_mfa` defaults to **false**. When true, the SDK sends
  `acr_values=https://refeds.org/profile/mfa` (appended to any configured
  `client.acr_values`) and accepts the login only if the verified ID token
  asserts MFA: `acr == "https://refeds.org/profile/mfa"`, or RFC 8176
  `amr` contains `mfa`. A bare `otp` amr is **not** accepted (it can be a
  single-factor login in other deployments).
- If the user has no second factor, or the server ignores `acr_values` and
  returns a level-1 token, the callback fails closed (`403`, code
  `unmet_authentication_requirements`) and **no session is written**. This keeps
  `require_mfa` honest while the server-side `acr_values`/step-up work lands.
- `acr`/`amr` are parsed from the verified ID token and exposed on the user and
  via `get_acr()`/`get_amr()`. They are never fabricated: a password-only login
  has `acr = None`, `amr = ["pwd"]` even if the user has MFA enrolled.
- The auth server must honour `acr_values` (step-up to MFA, or
  `unmet_authentication_requirements`) and issue `acr`/`amr` truthfully for the
  flow to succeed. The mock server implements this behaviour and can simulate a
  server that ignores `acr_values` (`MOCK_OAUTH_IGNORE_ACR=1`).

## PKCE

PKCE is optional. With `client.pkce: true` (default) the SDK sends a random
verifier and its `S256` challenge and includes `code_verifier` in the token
request body. Only `S256` is ever sent. With `client.pkce: false` no PKCE
parameters are sent. The auth server must accept requests both with and without
PKCE and, when a challenge is present, verify only `S256`.

## Token and session security notes

- `access_token`, `refresh_token`, `token_expires_at`, `token_scope`,
  `auth_acr`, `auth_amr` and the pending login live in the Flask session. Flask's
  default session is a **signed, not encrypted** cookie: tokens are visible to
  the browser (and any XSS/extension that reads cookies). Use HTTPS, a strong
  `SECRET_KEY`, appropriate cookie flags (`Secure`, `HttpOnly`, `SameSite`), and
  consider a server-side session store for higher-assurance deployments.
- The single-flight refresh cache holds the rotated token set in process memory
  for at most `client.refresh_cache_seconds` (default 30s), keyed by the SHA-256
  of the old refresh token.
- `clear_user()` is a local logout: it clears the Flask session and in-process
  cache entry, but does not call a revocation endpoint. Server-side access and
  refresh tokens remain valid until they expire or the server revokes the family
  (for example on password change, disabled account, or replay detection).
- The ID token is verified before its claims are trusted; it is not persisted in
  the session.
- The `/api/account/me` profile `id` is cross-checked against the verified ID
  token `sub` before a login is stored (S-8), so a token/profile mismatch
  cannot establish a session.
- Error pages HTML-escape messages/details (`html.escape`), fixing the v1
  unescaped error sink (AUTH-059).
- Error JSON bodies are `{"msg", "detail", "code"?, "retry_after"?, "redirect_url"?}`.
  On a throttled (`429`) token/profile response the upstream `Retry-After` is
  captured only after validating it as a short delay-seconds/HTTP-date value and
  is propagated as both the header and `retry_after`; it is never copied blindly
  into a response header. Other 5xx failures are surfaced as `502`.
- A disabled runtime (`enabled: false` / `missing_config="disabled"`) skips
  authentication entirely; see "Disabled configuration and `missing_config`".
- Token/profile/JWKS requests use configured timeouts and do not follow HTTP
  redirects (so a redirect cannot forward the client secret or bearer token).
  Place the service behind HTTPS / a trusted reverse proxy; never put secrets or
  tokens in URLs.

## Error responses

- `requires_login` / `requires_admin` with JSON clients and no session: `401`
  with `redirect_url` (the authorize URL).
- Callback failures:
  - `400` for invalid/expired state, missing code, malformed token/ID token,
    `subject_mismatch`, and token-endpoint `invalid_grant` (this also clears
    any existing local OAuth token state);
  - `403` for `access_denied` / `unmet_authentication_requirements`;
  - `429` (with `Retry-After` / `retry_after`) when the token endpoint is
    throttled; an existing session is preserved;
  - `502` for `invalid_client`, `invalid_request`, `unsupported_grant_type`,
    other token-endpoint 4xx, 5xx, network and other upstream failures; an
    existing session is preserved.
  `code` carries the RFC 6749/OIDC error when available (`invalid_state`,
  `invalid_request`, `invalid_grant`, `access_denied`,
  `unmet_authentication_requirements`, `subject_mismatch`, ...).
- Protected routes (refresh/profile):
  - `429` with `Retry-After` / `retry_after` when the token or profile endpoint
    is throttled; the session is kept and the request may be retried;
  - `502` with the upstream `code` preserved for `invalid_client`,
    `invalid_request`, `unsupported_grant_type`, other 4xx, 5xx, network or
    malformed-response failures; the session is kept;
  - only `invalid_grant` (or a profile `401`/`403` that persists after a
    successful refresh, or a missing refresh token) clears the session and
    starts login again.

## Validation mode (optional pydantic)

When pydantic is installed: token requests/responses and `/api/account/me`
payloads are schema-validated, and error payloads are serialized with schemas.
When pydantic is absent, the same fields are validated by hand (covered by the
test suite; a subprocess test blocks `pydantic` and runs a full login/admin
flow). Invalid payloads raise `OAuthResultError`.

## Frontend Zod schemas

`frontend/` exposes Zod schemas for the Flask-bound callback/error surface:

- `OAuthCallbackQuerySchema` — `code`, `state`, `error`, `error_description`
  (the v1 `token`/`original_path` callback params are gone).
- `OAuthErrorResponseSchema` — `msg`, optional `detail`, optional `code`,
  optional `redirect_url`.
- Helpers `parseOAuthCallbackQuery(URLSearchParams)` and
  `parseOAuthErrorPayload(payload)`.

```ts
import {
  OAuthCallbackQuerySchema,
  OAuthErrorResponseSchema,
  parseOAuthCallbackQuery,
} from "auth-connect-frontend";

const query = parseOAuthCallbackQuery(new URLSearchParams(window.location.search));
const err = OAuthErrorResponseSchema.parse(await response.json());
```

## Mock OIDC server (development)

`mock_oauth_server.py` implements the provider contract for local testing:

- `GET /.well-known/openid-configuration`, `GET /.well-known/jwks`
- `GET /oidc/authorize` — code flow; validates client/redirect/scope/PKCE;
  supports `state`, `nonce`, `acr_values` (MFA users get `acr`+`amr`, non-MFA
  users get `unmet_authentication_requirements`); `user_id=` selects a user for
  development
- `POST /oidc/token` — `authorization_code` and `refresh_token` grants; client
  credentials via form body or HTTP Basic; refresh rotation with family
  revocation on replay outside the 3s grace window; `Cache-Control: no-store`
- `GET /api/account/me` — profile with `groups`, **Bearer only**
- `GET /oidc/userinfo` — standard claims (no groups), **Bearer only**
- `GET /login`, `/logout`, `/` — browser convenience for local development

The retired v1 routes (`/oauth/connect`, `/api/oauth/token`, `/api/admin/*`) are
not implemented and return `404`.

### Mock config: `oauth.mock.config.json`

Copy `oauth.mock.config.example.json` to `oauth.mock.config.json` (gitignored)
and adjust `clients` (`id`, `secret`, `redirect_url`), `users` (`mfa: true/false`,
`groups`), and `groups`. The example uses client id `101` and secret
`someLongSecret`; do not reuse those values in a real deployment.

### Running the mock server

```bash
# from the parent of auth_connect so oauth.mock.config.json is found
python auth_connect/mock_oauth_server.py
```

Default port `8077`. Optional environment variables: `MOCK_OAUTH_PORT`,
`MOCK_OAUTH_CLIENT_ID`, `MOCK_OAUTH_CLIENT_SECRET`, `MOCK_OAUTH_REDIRECT_URL`,
`MOCK_OAUTH_ISSUER`, `MOCK_OAUTH_ACCESS_TTL`, `MOCK_OAUTH_REFRESH_TTL`,
`MOCK_OAUTH_IGNORE_ACR`, `MOCK_OAUTH_SECRET_KEY`.
Set `server.url` (and `server.issuer`, or omit issuer to use `server.url`) in
`oauth.config.json` to the mock URL, and ensure `client.url + callback_path`
matches the mock client's `redirect_url`.

## Migrating from v1

`auth_connect` v2 is a hard switch (O2-A / O3-A / D6):

| v1 | v2 |
|----|----|
| `GET /oauth/connect` + `?token=` authorize token | `GET /oidc/authorize` + `?code=...&state=...` (PKCE optional, S256) |
| `POST /api/oauth/token` with `client_secret` in query (DS-02) | `POST /oidc/token` with form body |
| `?oauth_token=` on profile/admin calls (DS-03) | `Authorization: Bearer` on `/api/account/me` only |
| No refresh (DS-04) | rotating refresh tokens + single-flight refresh |
| Fixed `state=new_request` / no state check (DS-01) | random `state` + `nonce`, session-bound, single-use, compare_digest |
| Shared `client_id`/old secret | each downstream uses its own `client_id` and a rotated secret |
| Bearer admin helpers (`get_users`, `get_groups`, `add_group`, ...) | removed; manage users/groups in the central auth UI |
| `profile_path`/`admin_user_path`/`admin_group_path` redirect routes | removed; link to the central UI directly |
| frontend `AdminUserRouteParamsSchema`, `AdminGroupRouteParamsSchema`, `OAuthRouteBindingsSchema` | removed with the redirect-route bindings |
| `server.connect_page`, `token_api`, `admin_*_api` | `server.authorize_endpoint`, `token_endpoint`, `profile_api`, `jwks_uri` |
| local-fork `_is_oauth_skipped` | public `is_oauth_skipped()`; `_is_oauth_skipped` remains as an identical alias |
| "boot without OAuth config" local stub | minimal `{"enabled": false}` and/or `init_app(..., missing_config="disabled")` |
| `oauth.config.json` secret may be old shared secret | required own client `id` + new `secret`; legacy keys fail fast |
| `requirements.txt`: flask, requests | adds `PyJWT[crypto]` |

Typical downstream changes:

1. Replace `oauth.config.json` with the new schema; set `client.id`/`secret`
   from the client's own credentials and `server.url`/`issuer`.
2. Remove calls to the deleted admin helpers (grants/admin pages must use the
   central auth UI; the SDK still supplies `get_user()` with `groups` and
   `requires_admin` for in-app authorization).
3. Check any code reading `session["access_token"]` or `?token=` callback flows;
   the callback now carries `code`/`state`, and the SDK handles tokens.
4. Install the new dependency (`PyJWT[crypto]`).
5. Remove links to `url_for("admin_user")`, `url_for("admin_group")`,
   `url_for("account_profile")`; the SDK no longer registers those redirect
   routes.
6. Replace local-fork `_is_oauth_skipped` imports with `oauth.is_oauth_skipped()`
   (the underscore alias still works).

### Deferred (not in this release)

The following local-fork/enterprise features are deliberately **not** provided
by v2 yet: calling `login_callback` inside the OAuth callback (it is still
called from `requires_login`/`requires_admin`), `User.mobile`/`real_name`,
`server.public_url`/`internal_url`, `OAUTH_*` environment-variable config,
`build_oauth_connect_url`, and `build_oauth_logout_url`. `clear_user()` remains
a local logout (no RP-initiated logout).

## File layout

```
auth_connect/
├── __init__.py
├── CHANGELOG.md
├── README.md
├── oauth.py                      # Public facade (v2 surface; removed v1 names raise advice)
├── frontend/                     # Frontend Zod schema package
│   ├── package.json
│   └── src/index.ts
├── core/
│   ├── constants.py
│   ├── exceptions.py
│   ├── models.py
│   ├── schemas.py                # Optional pydantic v2 schemas
│   ├── validation.py
│   ├── config.py                 # Load + fail-fast normalize/validate
│   ├── parsers.py
│   ├── oidc.py                   # PKCE, JWKS/ID-token verification, acr/amr
│   ├── refresh.py                # TokenSet + single-flight coordinator
│   ├── client.py                 # Token endpoint (form body) + account API (Bearer)
│   └── flask_integration.py      # State/nonce, callback, decorators, session
├── mock_oauth_server.py          # Development OIDC provider
├── oauth.config.example.json
├── oauth.mock.config.example.json
├── requirements.txt
└── tests/                        # unittest suite
    ├── test_oauth_flow.py        # mock OIDC end-to-end (DS-01..04, O3-A, D2-2)
    ├── test_config.py            # config validation / O2-A
    ├── test_oidc_helpers.py      # PKCE, ID token, parsing, Retry-After
    ├── test_refresh_coordinator.py
    ├── test_error_handling.py    # D-8: only invalid_grant clears the session
    ├── test_disabled_and_skip.py # D-3/D-4: is_oauth_skipped, minimal disabled
    ├── test_subject_binding.py   # S-8: profile id vs ID token sub
    ├── test_real_server_contract.py  # D-9: env-gated real auth server contract
    └── test_optional_pydantic.py
```

## Tests

```bash
# auth conda env (Python 3.11) with Flask/requests/PyJWT/cryptography installed
python -m unittest discover -s tests -v
```

Default run (no real-server env): **144 tests pass**, with the two D-9
real-server classes reported as skipped (`OK (skipped=2)`); no external service
is required. With the D-9 env configured, the suite runs **151 tests**.

The suite covers: state/nonce/verifier binding and replay/expiry rejection, DS-02
(body-only client secret), DS-03 (Bearer-only profile, query token refused),
DS-04 (automatic refresh, concurrent single-flight, 401/403 refresh-retry,
`invalid_grant` logout, transient failure handling), D-8 (only `invalid_grant`
clears the session; 429/`invalid_request`/`unsupported_grant_type`/
`invalid_client`/other 4xx/5xx/network preserve it and return identifiable
errors with `Retry-After` where applicable), O3-A (profile groups/admin
decision, removed v1 admin helpers), D2-2 (`require_mfa`, `acr_values`,
`acr`/`amr`, fail-closed when the server ignores `acr_values`), optional S256
PKCE, O2-A config isolation/legacy rejection, ID-token claim/signature checks,
S-8 profile `id` vs ID token `sub`, D-3 `is_oauth_skipped()` and its alias,
D-4/S-4 minimal `{"enabled": false}` and `missing_config`, path safety, and the
no-pydantic fallback.

### Real-server contract tests (D-9)

`tests/test_real_server_contract.py` is **opt-in** and skipped unless
`AUTH_CONNECT_REAL_URL` is set. It drives the SDK against a running auth server:
discovery/issuer and public RS256 JWKS; a real browser-equivalent password
(+TOTP when the account has MFA) login through `/oidc/authorize`, including
`/mfa/step-up` when needed; ID token `acr`/`amr` truthfulness and `require_mfa`;
`/api/account/me` with Bearer; and refresh-token rotation.

```bash
AUTH_CONNECT_REAL_URL=https://auth.example \
AUTH_CONNECT_REAL_CLIENT_ID=13 \
AUTH_CONNECT_REAL_CLIENT_SECRET='…' \
AUTH_CONNECT_REAL_REDIRECT_URI=https://app.example/oauth-callback \
AUTH_CONNECT_REAL_USERNAME=contract-user \
AUTH_CONNECT_REAL_PASSWORD='…' \
# only when the test account has TOTP MFA enrolled (base32 secret):
AUTH_CONNECT_REAL_TOTP_SECRET='…' \
python -m unittest discover -s tests -p "test_real_server_contract.py" -v
```

| Variable | Required | Meaning |
|---|---|---|
| `AUTH_CONNECT_REAL_URL` | yes (enables the module) | Public auth base URL, including any `SITE.base_url` mount (e.g. `https://auth.example/id`). |
| `AUTH_CONNECT_REAL_ISSUER` | no | Expected issuer if `SITE.issuer` differs from `AUTH_CONNECT_REAL_URL`; otherwise discovery's issuer must equal the URL. |
| `AUTH_CONNECT_REAL_CLIENT_ID` / `_SECRET` | for login tests | A real OIDC client whose `redirect_url` is `AUTH_CONNECT_REAL_REDIRECT_URI`. |
| `AUTH_CONNECT_REAL_REDIRECT_URI` | for login tests | Exact registered redirect URI; the test derives `client.url` + `callback_path` from it. |
| `AUTH_CONNECT_REAL_USERNAME` / `_PASSWORD` | for login tests | A normal account (no `mfa_reenroll_required`, no restricted/temp-password scope). |
| `AUTH_CONNECT_REAL_TOTP_SECRET` | for MFA accounts | Base32 TOTP secret; required when the account has MFA enabled (otherwise login tests skip). |
| `AUTH_CONNECT_REAL_TIMEOUT` | no | HTTP timeout (default `15` seconds). |

Prerequisites and behaviour:

- The client must be public or the account must be in its `allowed_groups`;
  CAPTCHA must be disabled for the test path (or the source IP must not trigger
  it), and the auth server must be reachable from the test host.
- Tests use a unique temporary config file (0600, removed afterwards); they never
  print secrets. Closed-loop redirects are handled by the Flask test client, so
  the redirect URI does not need to resolve to a running app.
- Environmental preconditions (missing variables, CAPTCHA required, restricted
  account, MFA account without a TOTP secret) produce **skips**; contract
  mismatches (wrong issuer, missing capabilities, rejected Bearer profile,
  missing `acr`/`amr`, failed refresh) fail.
- MFA accounts exercise the positive `require_mfa` path (verified `acr` is
  REFEDS MFA and `amr` contains `otp`); password-only accounts assert that MFA
  is **not** fabricated and that `require_mfa` fails closed with
  `unmet_authentication_requirements`.
- Verified locally against the auth backend with both a password-only account
  and a TOTP-MFA account (11 tests each, including discovery, login, Bearer
  profile, refresh and `require_mfa`). Do not commit real URLs, credentials or
  secrets.
