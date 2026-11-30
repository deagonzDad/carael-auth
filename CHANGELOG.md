# Changelog

## 0.2.1

Opt-in bug fixes and hardening; all defaults preserve `0.1.0` behavior.

* **Session logout & compatibility:** `AuthService.logout` revokes the entire
  session family when `stable_session_id=True`; `_create_refresh_token_with_session`
  only passes `family_id` and `session_started_at` when a control that needs
  them is enabled, preserving compatibility with `0.1.0` repositories.
* **Password reuse & config validation:** `PasswordPolicy.forbid_reuse` refuses
  reusing the current password in `AuthService.change_password`
  (`PASSWORD_REUSED`); `AuthService.__post_init__` validates that
  `preserve_caller_session_on_password_change=True` requires
  `session_bound_access_tokens=True`.
* **Injectable clock:** optional `clock` callable on `AuthService`,
  `PasswordResetService`, and `link_token_challenge` helpers.
* **Authoritative OAuth email:** `OAuthIdentity.hosted_domain` (`hd`) and
  `email_authoritative` property, populated by `GoogleOAuthProvider` and
  enforced when `AuthService.require_authoritative_oauth_email=True`.
* **Public exports & repository contracts:** exported `PasswordService`,
  `PasswordHashConfig`, and `get_password_service` from `volve_auth`, and
  extended `volve_auth.testing` contracts for `family_id`,
  `revoke_session_family`, `is_session_active`, and `must_change_password`.

## 0.2.0

Opt-in session, token, password, sign-in and RBAC controls; all defaults
preserve `0.1.0` behavior.

* **Session lifecycle & families:** `family_id` tracking across refresh
  rotations, `reuse_revocation` (`all_sessions` or `session_family`),
  `stable_session_id`, `JwtConfig.absolute_session_minutes` cap,
  `revoke_on_blocked_user`, `fingerprint_policy` (`revoke`, `refuse`, `ignore`),
  and `start_session_requires_active`.
* **Access tokens, cookies & CSRF:** `session_bound_access_tokens` (`sid`
  claim verified against the session row), `detailed_session_errors`
  (`session_revoked`, `session_reused`, `token_expired`), configurable refresh
  cookie (`cookie_name`, `cookie_path`, `samesite="strict"`), and a
  framework-free `require_csrf_header` helper.
* **Passwords & reset flows:** `PasswordPolicy` enforcement across
  registration, password change and reset, unconstrained login credentials,
  `User.must_change_password` flag, `keep_session_id` and caller session
  preservation on password change, and configurable
  `PasswordResetService.lifetime`.
* **Sign-in & Google OAuth:** custom `identifier_lookup`, optional
  `require_verified_email` gate, `GoogleOAuthProvider.verify_id_token`,
  `provision_unknown_identities`, and `clear_unverified_password_on_link`.
* **RBAC & permissions:** custom `permission_matcher`, optional `admin_bypass`,
  `permission_identity` deduplication key, and `scope_to_current_organization`.

## 0.1.0

Initial public release.

* **Core authentication:** domain dataclasses, ports and services for password,
  OTP and OAuth sign-in, rotating refresh-token sessions with atomic replay
  detection, security-stamp revocation and RBAC permission checks.
* **Framework- and ORM-agnostic:** no web-framework, ORM or storage dependency;
  hosts implement the repository ports over their own tables and verify them
  with the shared `volve_auth.testing` contracts.
* **Web and sync adapters:** `RequestContext`, `CookieSpec` and
  `AuthException(status_hint)` as the only framework touchpoints;
  `SyncAuthService` for synchronous frameworks (Flask, Django).
* **Centralized configuration:** `AuthSettings` (`JwtConfig`, `AuthConfig`,
  `PasswordHashConfig`) as plain dataclasses; reads no environment variables or
  files.
* **Built-in SSO providers:** `GoogleOAuthProvider` and `GitHubOAuthProvider`
  over stdlib `urllib` (swappable via `IHttpClient`), plus native mobile/desktop
  PKCE exchange-code flow (`oauth_native_callback`, `exchange_native_code`).
* **Password and email flows:** Argon2id hashing with automatic parameter
  upgrades on login, timing equalization for unknown emails, email verification
  and password reset (code + single-use link), passwordless SSO accounts with
  code-based password setup, and customizable Jinja2 email templates.
* **Runnable examples:** FastAPI, Flask and Django examples under `examples/`
  supporting both HttpOnly cookie mode and token mode (`X-Auth-Mode: token`).
