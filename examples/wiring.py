"""Runnable mock wiring shared by every example.

Everything here lives in memory so the examples run with no database, no mail
server and no OAuth account. It is a stand-in, not a production setup: each
``# REPLACE`` comment marks the line you swap for your own implementation.

* storage:  ``StubUnitOfWork`` -> your unit of work over your own tables
* email:    ``RecordingEmailProvider`` -> your ``IEmailProvider`` (SMTP, API...)
* SSO:      ``StaticOauthProvider`` -> your ``IOauthProvider`` per provider
* secrets:  the demo JWT keys -> long random values from your secret store
"""

from dataclasses import dataclass, replace
from urllib.parse import urlencode

from volve_auth.application.config import AuthConfig
from volve_auth.application.email_templates import EmailTemplates
from volve_auth.application.email_verification_service import EmailVerificationService
from volve_auth.application.jwt_manager import JwtConfig
from volve_auth.application.native_oauth import is_valid_challenge, redirect_allowed
from volve_auth.application.oauth_flow import OAuthState
from volve_auth.application.oauth_identity import OAuthIdentity
from volve_auth.application.password_reset_service import PasswordResetService
from volve_auth.application.ports import TokenData
from volve_auth.application.request_context import RequestContext
from volve_auth.application.security_service import SecurityService
from volve_auth.application.service import AuthService
from volve_auth.application.settings import AuthSettings
from volve_auth.domain.exceptions import (
    AuthBadRequestException,
    AuthForbiddenException,
    AuthUnauthorizedException,
)
from volve_auth.sso.github import GitHubOAuthProvider  # noqa: F401
from volve_auth.sso.google import GoogleOAuthProvider  # noqa: F401
from volve_auth.sso.registry import OauthProviderRegistry
from volve_auth.testing import (
    RecordingEmailProvider,
    StaticOauthProvider,
    StubUnitOfWork,
)

APP_NAME = 'Acme'
FRONTEND_URL = 'http://localhost:3000'

# The package reads no environment variable and no file: you build the
# configuration objects yourself. The demo secrets below only make the example
# run; in production take long random values from your secret store or your
# environment (read with whatever loader or names you prefer).
DEMO_JWT = JwtConfig(
    secret_key='demo-access-secret-change-me-0123456789',
    refresh_secret_key='demo-refresh-secret-change-me-0123456789',
)


def require_ajax_header(value: str | None) -> None:
    """Refuse cross-site form posts to the endpoints that act on the refresh cookie.

    A browser cannot add a custom header to a cross-site form submission, so
    requiring one (your SPA sends ``X-Requested-With: XMLHttpRequest``) is a
    cheap CSRF defence on top of the SameSite cookie attribute.
    """
    if value != 'XMLHttpRequest':
        raise AuthForbiddenException('Missing X-Requested-With header')


def bearer_token(authorization: str | None) -> str:
    """The access token from an ``Authorization: Bearer <token>`` header."""
    scheme, _, token = (authorization or '').partition(' ')
    if scheme.lower() != 'bearer' or not token.strip():
        raise AuthUnauthorizedException('Missing bearer token')
    return token.strip()


def is_token_mode(auth_mode: str | None) -> bool:
    """Native, desktop and mobile apps send ``X-Auth-Mode: token``.

    They have no browser cookie jar, so they receive the refresh token in the
    JSON body and send it back in the body. Web apps leave the header out and
    keep the token in an HttpOnly cookie that JavaScript cannot read.
    """
    return (auth_mode or '').lower() == 'token'


def pick_refresh_token(
    *,
    auth_mode: str | None,
    ajax_header: str | None,
    cookie: str | None,
    body_token: str | None,
) -> str | None:
    """Where the refresh token comes from, with CSRF protection where needed.

    A cookie is sent by the browser on its own, so a cookie token needs the
    ``X-Requested-With`` header; a token the app puts in the body deliberately
    is not ambient and needs no such guard.
    """
    if is_token_mode(auth_mode):
        return body_token
    require_ajax_header(ajax_header)
    return cookie


def token_body(tokens: TokenData) -> dict[str, str | int]:
    """The JSON a token-mode client receives (refresh token included)."""
    return {
        'access_token': tokens['access_token'],
        'refresh_token': tokens['refresh_token'],
        'expire_in': tokens['expire_in'],
        'refresh_expire_in': tokens['refresh_expire_in'],
    }


def sso_context(context: RequestContext, state: OAuthState) -> RequestContext:
    """The provider redirect is a plain navigation with no custom headers, so
    the device id the browser sent at ``/start`` travels in the OAuth state."""
    return replace(context, device_id=state.device_id or context.device_id)


def native_start(
    config: AuthConfig, redirect_uri: str | None, code_challenge: str | None
) -> tuple[str | None, str | None]:
    """Validate the native-app parameters of ``/oauth/<provider>/start``.

    Send both (a native app) or neither (a browser). The redirect must be one
    you registered in ``AuthConfig.native_redirect_uris``, so a link someone else
    crafted cannot send the one-time code to an address of their choosing.
    """
    if redirect_uri is None and code_challenge is None:
        return None, None
    if not redirect_uri or not code_challenge:
        raise AuthBadRequestException('redirect_uri and code_challenge go together')
    if not redirect_allowed(redirect_uri, config.native_redirect_uris):
        raise AuthBadRequestException('redirect_uri is not registered')
    if not is_valid_challenge(code_challenge):
        raise AuthBadRequestException('Invalid code_challenge')
    return redirect_uri, code_challenge


def native_target(config: AuthConfig, state: OAuthState) -> str:
    """The redirect to answer a native sign-in with, checked again on return."""
    target = state.redirect_uri
    if not target or not redirect_allowed(target, config.native_redirect_uris):
        raise AuthBadRequestException('Invalid OAuth state')
    return target


def native_return(target: str, **params: str) -> str:
    """``target`` with the code (or an error) added as query parameters."""
    separator = '&' if '?' in target else '?'
    return f'{target}{separator}{urlencode(params)}'


def sso_failure(exc: Exception) -> AuthBadRequestException:
    """Provider adapters can raise anything (network errors, bad codes); answer
    with a clean 400 instead of leaking a 500."""
    return AuthBadRequestException('OAuth sign-in failed')


@dataclass
class Container:
    """Everything a route needs, built once at startup."""

    config: AuthConfig
    auth: AuthService
    email_verification: EmailVerificationService
    password_reset: PasswordResetService
    security: SecurityService
    oauth_registry: OauthProviderRegistry
    outbox: RecordingEmailProvider


def build() -> Container:
    # REPLACE: a unit of work that opens your repositories (see the README).
    # This one instance is shared by every service and request, which is fine
    # for an in-memory demo; a real unit of work must give each request its own
    # session, so build or scope it per request.
    uow = StubUnitOfWork()

    # REPLACE: your mailer. The recording one keeps messages in ``outbox.sent``
    # as (recipient, subject, html) so you can read the code while testing.
    outbox = RecordingEmailProvider()

    # REPLACE: one real provider per sign-in button. This fake vouches for a
    # fixed person and accepts the code 'demo-code'. For the real ones, build
    # AuthConfig with the credentials and register what you want to offer:
    #
    #     oauth_registry.register(GoogleOAuthProvider(config.google))
    #     oauth_registry.register(GitHubOAuthProvider(config.github))
    #
    # NOTE: a provider you do not register does not exist. /oauth/<name>/start
    # answers 400 "OAuth provider '<name>' is not configured" and nothing else
    # is affected, so Google can work while GitHub is off. A provider you do
    # register with a missing client_id, client_secret or redirect_uri raises
    # ValueError right here at startup, naming the missing fields.
    oauth_registry = OauthProviderRegistry()
    oauth_registry.register(
        StaticOauthProvider(
            OAuthIdentity(
                account_id='github-42',
                email='octocat@example.com',
                name='Octocat',
                # REPLACE: set from the provider's own verified-email claim.
                email_verified=True,
            ),
            provider_name='github',
            code='demo-code',
        )
    )

    # One object holds every setting; each part has defaults you can override.
    settings = AuthSettings(
        jwt=DEMO_JWT,
        auth=AuthConfig(
            cookie_secure=False,  # REPLACE: keep True behind HTTPS
            frontend_url=FRONTEND_URL,
            # Redirect URIs your native apps listen on. Empty = native SSO off.
            native_redirect_uris=('com.acme.app:/oauth', 'http://127.0.0.1/oauth'),
        ),
    )
    config = settings.auth
    password_service = settings.password_service()
    jwt_manager = settings.jwt_manager()

    auth = AuthService(
        uow=uow,
        password_service=password_service,
        jwt_manager=jwt_manager,
        email_provider=outbox,
        oauth_registry=oauth_registry,
    )
    # Optional: EmailTemplates.from_directory('email_templates/') for your HTML.
    templates = EmailTemplates.default()
    email_verification = EmailVerificationService(
        uow=uow,
        email_provider=outbox,
        app_name=APP_NAME,
        verify_url=f'{FRONTEND_URL}/verify-email',
        templates=templates,
    )
    password_reset = PasswordResetService(
        uow=uow,
        email_provider=outbox,
        password_service=password_service,
        app_name=APP_NAME,
        reset_url=f'{FRONTEND_URL}/reset-password',
        templates=templates,
    )
    security = SecurityService(jwt_manager=jwt_manager, uow=uow)
    return Container(
        config=config,
        auth=auth,
        email_verification=email_verification,
        password_reset=password_reset,
        security=security,
        oauth_registry=oauth_registry,
        outbox=outbox,
    )


container = build()
config = container.config
auth = container.auth
email_verification = container.email_verification
password_reset = container.password_reset
security = container.security
oauth_registry = container.oauth_registry
outbox = container.outbox
