# volve-auth

Framework-, ORM- and storage-agnostic authentication for Python 3.11+: password
and OTP sign-in, refresh-token sessions, JWTs, OAuth sign-in and RBAC checks.

The package ships the **structure**, not the storage. You define your own user
model and tables, shaped by what your application needs, and implement a small
set of ports over whatever you store them in.

| You provide | The package defines |
| :--- | :--- |
| Tables or collections, in your own schema | `User`, `DeviceSession`, `Account`, `EmailOtp`, ... dataclasses |
| Repository implementations | `IUserRepository`, `ISessionRepository`, `IAccountRepository`, OTP ports |
| A unit of work that opens them | `AuthUnitOfWork` |
| Email delivery, OAuth provider adapters | `IEmailProvider`, `IOauthProvider` |
| Web framework glue | `AuthService`, `RequestContext`, `CookieSpec`, `SyncAuthService` |

## Install

This package is not published on PyPI yet. Install it directly from GitHub,
pinned to a tag or commit (the repository is `carael-auth`; it installs the
`volve-auth` package, imported as `volve_auth`):

```bash
pip install "volve-auth @ git+https://github.com/deagonzDad/carael-auth.git@v0.1.0"
```

Or with `uv`:

```bash
uv add "volve-auth @ git+https://github.com/deagonzDad/carael-auth.git@v0.1.0"
```

Runtime dependencies are `argon2-cffi`, `jinja2`, `pydantic[email]` and `pyjwt`.
There are no web-framework or database dependencies.

## Quickstart

```python
from volve_auth.application.dtos import UserLoginRequest
from volve_auth.application.email_verification_service import EmailVerificationService
from volve_auth.application.jwt_manager import JwtConfig, JWTManager
from volve_auth.application.request_context import RequestContext
from volve_auth.application.service import AuthService
from volve_auth.internal.password_hasher import PasswordService
from volve_auth.sso.registry import OauthProviderRegistry

auth = AuthService(
    uow=my_unit_of_work,  # your AuthUnitOfWork
    password_service=PasswordService(),
    jwt_manager=JWTManager(
        # Use two different random secrets of at least 32 characters each, e.g. from
        # python -c "import secrets; print(secrets.token_urlsafe(48))"
        JwtConfig(
            secret_key=my_access_secret,
            refresh_secret_key=my_refresh_secret,
        )
    ),
    email_provider=my_email_provider,  # your IEmailProvider
    oauth_registry=OauthProviderRegistry(),
)

user = await auth.register('ada@example.com', 'correct horse battery')

verification = EmailVerificationService(
    uow=my_unit_of_work, email_provider=my_email_provider
)
await verification.send_code(user.email)
# `code` is the 6-digit code the user received and typed back
await verification.verify(user.email, code)

tokens = await auth.login(
    UserLoginRequest(email='ada@example.com', password='correct horse battery'),
    RequestContext(user_agent='my-app/1.0', client_ip='203.0.113.7'),
)
```

A new account is unverified, and `login` refuses it until `verify` accepts the
code that `send_code` mailed. In a web application these are usually separate
requests. `login` returns the access token, the refresh token and their
lifetimes.

## Bring your own storage

Your unit of work exposes one repository per port, as attributes of the scope an
`async with` opens:

| Attribute | Port |
| :--- | :--- |
| `auth` | `IAuthRepository` (users, sessions and accounts together) |
| `consumer_otp` | `IConsumerOtpRepository` |
| `email_otp` | `IEmailOtpRepository` |
| `password_reset` | `IPasswordResetRepository` |
| `exchange_code` | `IExchangeCodeRepository` (native SSO; one-time, atomic `consume`) |

`IAuthRepository` is the composition of `IUserRepository`,
`ISessionRepository` and `IAccountRepository`, so a backend can implement the
slices separately. The package never says how a user is stored: add the columns
or fields your product needs and map them to `volve_auth.domain.models.User`.

Whatever you store it in (SQLAlchemy, Django ORM, Mongo, plain SQL), verify the
implementation with the shared contracts:

```python
from volve_auth.testing import SessionRepositoryContract


@pytest.fixture
def sessions(): ...  # your ISessionRepository, on isolated storage


@pytest.fixture
def user_id(): ...  # a UUID your backend already holds


class TestSessions(SessionRepositoryContract):
    pass
```

`AccountRepositoryContract`, `EmailOtpRepositoryContract` and
`ExchangeCodeRepositoryContract` work the same way.
The contracts are `async` and need an asyncio-aware pytest.

## SSO providers

An OAuth provider implements two methods and registers itself by name:

```python
class MyProvider(IOauthProvider):
    provider_name = 'my-idp'

    def begin(self, state: str) -> str: ...  # consent-screen URL
    async def complete(self, code: str) -> OAuthIdentity: ...


registry.register(MyProvider())
url = auth.begin_oauth('my-idp', state)
tokens = await auth.oauth_callback('my-idp', code, context)
```

The package ships `GoogleOAuthProvider` and `GitHubOAuthProvider`
(`volve_auth.sso.google`, `volve_auth.sso.github`), built from `AuthConfig.google`
and `AuthConfig.github`, with no extra dependency:

```python
registry.register(GoogleOAuthProvider(settings.auth.google))
registry.register(GitHubOAuthProvider(settings.auth.github))
```

> **NOTE:** a provider you do not register does not exist. Signing in with it
> fails with `AuthBadRequestException("OAuth provider 'github' is not
> configured")` (HTTP 400) and nothing else is affected, so Google can work while
> GitHub is off. Registering one with a missing `client_id`, `client_secret` or
> `redirect_uri` raises `ValueError` when the object is built, at startup, naming
> the missing fields. Any other provider (Facebook, Microsoft, your own IdP) is
> yours to implement as `IOauthProvider`; names are plain strings, so the
> package needs no change.

Provider names are plain strings, so new providers need no change to the
package. Native mobile and desktop apps sign in through the system browser with
a PKCE-bound one-time code (`oauth_native_callback`, `exchange_native_code`);
see [examples/README.md](examples/README.md). Return an `OAuthIdentity` only for an email the provider has verified:
accounts are linked by email.

## RBAC helpers

```python
from volve_auth.rbac.policy import has_permission

has_permission(user, 'orders:read')  # True for admins and matching grants
```

`manage` on a resource covers every action on it. Resources are plain strings;
`Resource` lists only the built-in ones.

## Framework glue

The services never touch a request or response object.

* `RequestContext(user_agent, client_ip, device_id)` carries the client; build
  it in your framework's dependency or middleware.
* `refresh_cookie`, `clear_refresh_cookie` and `oauth_state_cookie` return a
  `CookieSpec`; apply it with your framework's cookie API.
* Auth errors derive from `AuthException` and carry `status_hint`; map them to
  your framework's error responses.
* `SyncAuthService` wraps `AuthService` for synchronous frameworks (Flask,
  Django views) over one background event loop.

Runnable examples for FastAPI, Flask and Django are in the repository under
`examples/`. They cover register, email verification, login, refresh, logout,
password reset and SSO against an in-memory mock, so they run with no database
or mail server. See [examples/README.md](examples/README.md) for a curl
walkthrough and the checklist for replacing the mock with your own storage,
mailer and OAuth providers.

## Configuration

All settings live in one object, `AuthSettings`, built from plain dataclasses:
`AuthSettings(jwt=JwtConfig(...), auth=AuthConfig(...), password=PasswordHashConfig(...))`.
Only the two JWT secrets are required; everything else has a default you can
override. The package reads no environment variable and no file, so you load
your values however and under whatever names you like. See
[docs/configuration.md](docs/configuration.md). The same page explains accounts
that only sign in with SSO and how they set a password with an emailed code.

## Security notes

* **JWT keys:** `JwtConfig` rejects secrets shorter than 32 characters, identical
  access and refresh secrets, and non-HMAC algorithms. Generate each with
  `secrets.token_urlsafe(48)`.
* **SSO:** set `OAuthIdentity.email_verified=True` only when the provider itself
  confirmed the address. An unverified email is refused for a first sign-in,
  because linking by an unproven address would let someone take over an account.
* **Disabled accounts:** `is_active=False` blocks login, refresh, SSO and
  `SecurityService.authenticate`.
* **Refresh tokens rotate.** Replaying a used one ends every session of that
  account. `ISessionRepository.revoke_refresh_token_by_jti` must be an atomic
  compare-and-set that returns whether it revoked the row, so two parallel
  refreshes of one token cannot both succeed.
* **Password hashes upgrade** on the next successful login when argon2's
  parameters have been raised.
* **Registration answers "already exists"** for a registered address, so it
  reveals which emails have accounts. Login, resend and password reset do not.
  Put your own rate limiting in front of `login`, `register` and the code
  endpoints; the package only limits attempts per one-time code.
* This package has not had an independent security audit.

## Email templates

Verification and password-reset emails use a neutral default HTML that says
"Your Company" until you pass `app_name='Your Product'` to the services. To
use your own design, export the defaults, edit them and load them with
`EmailTemplates.from_directory(...)`. See [docs/email-templates.md](docs/email-templates.md).

## Development

```bash
uv sync
uv run pytest
uv run ruff check
uv run ty check src tests
```

The package supports Python 3.11 to 3.14.

## License

Released under the [MIT License](LICENSE). Anyone may use, modify and
redistribute it, provided the copyright notice is kept.

## Author

Created and maintained by Denis Dzib.
