# Changelog

All notable changes to `auth_connect`. Dates are local (Asia/Shanghai); commits
are local until the maintainer pushes.

## Unreleased

Follow-up hardening on top of the v2 SDK (`6fa9dde`).


### Merge of `origin/master` (2026-12-24)

- Merged the five remote v1-fork commits (`d37c669`, `a482e69`, `4c1161e`,
  `249b6a4`, `b10d0b9`) into `master` while keeping the v2 tree (`3be543f`).
  Each remote change was reviewed and deliberately not carried into v2:
  - `d37c669` (`_is_oauth_skipped` export) — v2 already exports
    `is_oauth_skipped` and the `_is_oauth_skipped` alias (D-3).
  - `a482e69` (callback `login_callback`, `mobile`/`real_name`,
    `build_oauth_connect_url`) — D-1/D-2/D-3 are deferred for the
    kwjw/kwjw_dc/help_chat/neops compatibility track; the remote code targets
    the removed v1 flow.
  - `4c1161e` (`build_oauth_logout_url`) — D-3 deferred; browser logout keeps
    current-session-only semantics.
  - `249b6a4` (env config + `public_url`/`internal_url`) — D-4 deferred; the
    remote implementation calls the removed v1 endpoints (`/oauth/connect`,
    `/api/oauth/token`).
  - `b10d0b9` (missing config → disabled stub by default) — v2 supports the
    minimal `{"enabled": false}` config and opt-in
    `init_app(..., missing_config="disabled")`; the default stays fail-fast.
- Remote history is preserved by the merge commit (normal push, no force-push).

### Added

- **D-3** — public `oauth.is_oauth_skipped()` helper: returns `True` when
  auth_connect is not initialized on the current app, when OAuth is disabled,
  or when the request IP is whitelisted. `oauth._is_oauth_skipped` is kept as an
  identical compatibility alias for the local downstream fork.
- **D-4 / S-4** — minimal disabled configuration `{"enabled": false}` (no
  `server`/`client` required) and `init_app(..., missing_config="fail"|"disabled")`
  (default `"fail"`). With `"disabled"`, a missing config file logs a warning
  and starts an explicitly disabled runtime with no callback route and no
  ID-token verifier; malformed/unreadable configs still fail fast. Disabled is
  for local/development/compatibility use only and does not authenticate users.
- **D-9** — env-gated real auth-server contract tests
  (`tests/test_real_server_contract.py`, skipped unless
  `AUTH_CONNECT_REAL_URL` is set) covering discovery/issuer/JWKS, real login
  (password + TOTP when enrolled), `/api/account/me` Bearer profile,
  `acr`/`amr`/`require_mfa`, and refresh rotation. README documents the
  environment variables and prerequisites.
- `Retry-After` handling: token/profile 429 responses preserve the validated
  upstream `Retry-After` header and expose it in JSON as `retry_after`.
- Error code `subject_mismatch` when the profile user `id` does not equal the
  verified ID token `sub` (S-8); access errors also include the upstream `code`
  where applicable.

### Changed

- **D-8** — only `invalid_grant` clears the local OAuth session. HTTP `429`,
  `invalid_request`, `unsupported_grant_type`, `invalid_client`, other token
  endpoint 4xx, 5xx and network failures keep the session and return an
  identifiable error (`429` with `Retry-After`, or `502` with the upstream
  `code`), so a retry can succeed without forcing a login. Callback
  `invalid_grant` clears existing local token state; other callback token
  errors preserve it. A profile `401`/`403` that persists after a successful
  refresh still clears the session and requires login.
- **S-8** — the callback now cross-checks `/api/account/me` `User.id` against
  the verified ID token `sub` before writing any session state.
- `init_app` does not register the callback route and does not construct an
  ID-token verifier when OAuth is disabled.
- Error responses and README updated for the new retention/retry semantics;
  the frontend `OAuthErrorResponseSchema` gained optional `retry_after`.

### Deferred (not part of this release)

- D-1 (calling `login_callback` inside the OAuth callback), D-2 (`mobile`/
  `real_name` on `User`), D-4 dual `server.public_url`/`internal_url` and
  `OAUTH_*` environment configuration, and the `build_oauth_connect_url` /
  `build_oauth_logout_url` helpers remain deferred.

## v2.0.0 — 2026-12-22 (`6fa9dde`)

Initial auth_connect v2: OIDC authorization code flow with optional S256 PKCE,
session-bound `state`/`nonce`, form-body client credentials, Bearer profile via
`/api/account/me` (O3-A), rotating refresh tokens with process-local
single-flight, verified RS256 ID tokens with `acr`/`amr` and `require_mfa`,
O2-A per-client configuration with fail-fast validation, hardened mock OIDC
server, updated frontend schemas and README migration guide. Removed the v1
query-token/query-secret protocol and bearer admin helpers.
