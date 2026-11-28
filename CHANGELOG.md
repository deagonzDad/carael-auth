# Changelog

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
