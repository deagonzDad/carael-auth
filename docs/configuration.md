# Configuration

You build the configuration objects yourself and pass them to the services. The
package reads no environment variable and no file: where the values come from
(environment variables under any names you like, a secrets manager, a config
file, constants) is your application's decision, and plain dataclass
construction is the only interface.

## One settings object

`AuthSettings` holds all of the configuration in one place: `settings.auth` (web,
email and SSO), `settings.jwt` (tokens) and `settings.password` (hashing cost).

```python
from volve_auth.application.config import AuthConfig
from volve_auth.application.jwt_manager import JwtConfig
from volve_auth.application.settings import AuthSettings
from volve_auth.internal.password_hasher import PasswordHashConfig

env = my_loader()   # your .env reader, secrets manager, ... with your own names

settings = AuthSettings(
    jwt=JwtConfig(
        secret_key=env['JWT_SECRET_K'],
        refresh_secret_key=env['JWT_REFRESH_K'],
    ),
    auth=AuthConfig(
        cookie_secure=env['SECURE'] == 'true',
        frontend_url=env['FRONTEND'],
        native_redirect_uris=('com.example.app:/oauth', 'http://127.0.0.1/oauth'),
    ),
    password=PasswordHashConfig(time_cost=int(env['COST'])),
)

auth = AuthService(
    ...,
    password_service=settings.password_service(),
    jwt_manager=settings.jwt_manager(),
)
```

* Only the two JWT secrets are required. Every other field has a default, so
  `AuthSettings(jwt=JwtConfig(...))` is a complete configuration.
* You convert types yourself (`int(...)`, `== 'true'`), because you read the values.
* Each part validates its own values: `JwtConfig` rejects secrets shorter than 32
  characters, identical secrets and non-HMAC algorithms; `PasswordHashConfig`
  rejects costs below 1.
* The objects are frozen. To change one, build a new one, or use
  `dataclasses.replace(settings.auth, cookie_secure=False)`.
* You can use the parts alone: `PasswordService.from_config(PasswordHashConfig(...))`
  and `JWTManager(JwtConfig(...))`.

## SSO provider credentials

`AuthConfig.google` and `AuthConfig.github` hold `client_id`, `client_secret` and
`redirect_uri`. The package turns them into providers only when you ask:

```python
registry.register(GoogleOAuthProvider(settings.auth.google))
registry.register(GitHubOAuthProvider(settings.auth.github))
```

NOTE: nothing is registered for you, so a provider you leave out is unavailable:
`/oauth/github/start` answers 400 `OAuth provider 'github' is not configured`
while Google keeps working. Registering one with a missing credential raises
`ValueError` at startup (`GitHub OAuth is not configured: missing client_secret`).
`AuthConfig.facebook` is only a place to keep values; write an `IOauthProvider`
for it. Both built-in providers accept your own `IHttpClient` as `http=` (the
default uses `urllib`, with a 10 second timeout) and a `scope=` override.
GitHub's email comes from its verified, primary address; if it has none, the
sign-in is refused rather than trusting an unproven one.

## Defaults

Defaults are plain dataclass fields, so you can see and change them in one place:

```python
JwtConfig(secret_key=..., refresh_secret_key=..., access_token_minutes=10)
AuthConfig(cookie_secure=False)
PasswordHashConfig(time_cost=4, memory_cost=131072)
```

The password defaults are argon2-cffi's own, so they follow its
recommendations. Raising them never breaks stored passwords: every hash carries
the settings it was made with, still verifies, and is replaced with one using
the new settings the next time its owner signs in.

## Accounts without a password (SSO only)

A person who signs up with Google or GitHub has no password. That has three
consequences:

* A password login for that address raises `PasswordNotSetException` (HTTP 400,
  `details.code == "PASSWORD_NOT_SET"`) so your client can show "sign in with
  your provider, or use forgot password". This does tell a caller that the
  address exists and is SSO-only, which registration already reveals. To answer
  with the generic wrong-password error instead, build `AuthService` with
  `reveal_passwordless_accounts=False`.
* They can get a password with **forgot password** (`PasswordResetService`).
* A signed-in one can set a password without an old one, by proving they own the
  mailbox: `request_for_account(user_id)` emails a code, and
  `set_password_with_code(user_id, code, new_password, user_agent, device_id)`
  stores the password. This also works for an account that already has one, as
  a way to replace it. The caller's own session stays signed in; every other one
  ends. `change_password` (which needs the current password) raises
  `PasswordNotSetException` for these accounts so the client can switch to the
  code flow.
