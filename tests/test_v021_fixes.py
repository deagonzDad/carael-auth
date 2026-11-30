"""Focused unit tests for 0.2.1 fixes (LIB-05/29, 12, 14/30, 28, 31, 32, 33)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

import pytest

import volve_auth
from volve_auth import (
    PasswordHashConfig,
    PasswordService,
    __version__,
    get_password_service,
)
from volve_auth.application.config import GoogleOAuthConfig
from volve_auth.application.dtos import UserLoginRequest
from volve_auth.application.jwt_manager import JwtConfig, JWTManager
from volve_auth.application.link_token_challenge import (
    consume_code,
    issue_challenge,
    redeem_link_token,
)
from volve_auth.application.oauth_identity import OAuthIdentity
from volve_auth.application.password_reset_service import PasswordResetService
from volve_auth.application.request_context import RequestContext
from volve_auth.application.service import AuthService
from volve_auth.domain.exceptions import (
    AuthBadRequestException,
    AuthForbiddenException,
    InvalidOtpException,
    InvalidTokenException,
)
from volve_auth.domain.models import PasswordPolicy, User
from volve_auth.sso.google import GoogleOAuthProvider
from volve_auth.sso.registry import OauthProviderRegistry
from volve_auth.testing import (
    InMemoryAuthRepository,
    InMemoryEmailOtpRepository,
    InMemoryPasswordResetRepository,
    RecordingEmailProvider,
    StaticOauthProvider,
    StubUnitOfWork,
)

CTX = RequestContext(user_agent='test-agent', device_id='dev-1')


def _jwt() -> JWTManager:
    return JWTManager(
        JwtConfig(
            secret_key='s' * 32,
            refresh_secret_key='r' * 32,
            access_token_minutes=15,
            refresh_token_minutes=60,
        )
    )


def _service(
    repo: InMemoryAuthRepository | None = None,
    *,
    oauth_providers: list[StaticOauthProvider] | None = None,
    **kwargs: Any,
) -> tuple[AuthService, InMemoryAuthRepository, PasswordService]:
    auth_repo = repo or InMemoryAuthRepository()
    uow = StubUnitOfWork(auth=auth_repo)
    pw = PasswordService()
    registry = OauthProviderRegistry()
    for provider in oauth_providers or []:
        registry.register(provider)
    svc = AuthService(
        uow=uow,
        password_service=pw,
        jwt_manager=_jwt(),
        email_provider=RecordingEmailProvider(),
        oauth_registry=registry,
        **kwargs,
    )
    return svc, auth_repo, pw


async def _seed_user(
    repo: InMemoryAuthRepository,
    pw: PasswordService,
    email: str = 'alice@example.test',
    password: str = 'OldPassword1!',
) -> User:
    return await repo.save(
        User(
            email=email,
            password=pw.hash_password(password),
            is_active=True,
            is_email_verified=True,
        )
    )


# --- LIB-05 / LIB-29: logout revokes session family when stable_session_id=True ---


async def test_logout_with_stable_session_id_revokes_entire_family() -> None:
    svc, repo, pw = _service(
        stable_session_id=True,
        session_bound_access_tokens=True,
    )
    user = await _seed_user(repo, pw)
    assert user.id is not None

    first = await svc.login(
        UserLoginRequest(email=user.email, password='OldPassword1!'), CTX
    )
    second = await svc.refresh(first['refresh_token'], CTX)

    # Logout using the rotated (first) token must revoke the whole family,
    # including the newer second token.
    await svc.logout(first['refresh_token'])

    assert await repo.list_active_sessions(user.id) == []
    with pytest.raises(InvalidTokenException):
        await svc.refresh(second['refresh_token'], CTX)


async def test_logout_without_stable_session_id_only_revokes_given_jti() -> None:
    svc, repo, pw = _service(stable_session_id=False)
    user = await _seed_user(repo, pw)
    assert user.id is not None

    first = await svc.login(
        UserLoginRequest(email=user.email, password='OldPassword1!'), CTX
    )
    second = await svc.refresh(first['refresh_token'], CTX)

    # Logging out with the already-rotated first token does not revoke the second.
    await svc.logout(first['refresh_token'])
    assert len(await repo.list_active_sessions(user.id)) == 1
    refreshed = await svc.refresh(second['refresh_token'], CTX)
    assert refreshed['access_token']


# --- LIB-12: PasswordPolicy.forbid_reuse ---


async def test_change_password_forbids_reuse_when_enabled() -> None:
    svc, repo, pw = _service(
        password_policy=PasswordPolicy(min_length=8, forbid_reuse=True)
    )
    user = await _seed_user(repo, pw, password='SamePassword1!')
    assert user.id is not None
    await svc.login(
        UserLoginRequest(email=user.email, password='SamePassword1!'), CTX
    )

    with pytest.raises(AuthBadRequestException) as exc_info:
        await svc.change_password(
            user.id,
            'SamePassword1!',
            'SamePassword1!',
            user_agent=CTX.user_agent,
            device_id=CTX.device_id,
        )
    assert exc_info.value.details == {'code': 'PASSWORD_REUSED'}


async def test_change_password_allows_reuse_by_default() -> None:
    svc, repo, pw = _service(password_policy=PasswordPolicy(min_length=8))
    user = await _seed_user(repo, pw, password='SamePassword1!')
    assert user.id is not None
    await svc.login(
        UserLoginRequest(email=user.email, password='SamePassword1!'), CTX
    )

    await svc.change_password(
        user.id,
        'SamePassword1!',
        'SamePassword1!',
        user_agent=CTX.user_agent,
        device_id=CTX.device_id,
    )


# --- LIB-14 / LIB-30: preserve_caller_session_on_password_change validation ---


def test_preserve_caller_session_requires_session_bound_access_tokens() -> None:
    with pytest.raises(ValueError, match='session_bound_access_tokens=True'):
        _service(
            preserve_caller_session_on_password_change=True,
            session_bound_access_tokens=False,
        )

    svc, _, _ = _service(
        preserve_caller_session_on_password_change=True,
        session_bound_access_tokens=True,
    )
    assert svc.preserve_caller_session_on_password_change is True


# --- LIB-28: v0.1.0 repository compatibility under default settings ---


class _V010SessionRepo(InMemoryAuthRepository):
    """Simulates a 0.1.0 repository without family_id or session_started_at."""

    async def create_refresh_token_session(  # ty: ignore[incompatible-method-override]
        self,
        user_id: UUID,
        expires_at: datetime,
        user_agent: str | None = None,
        forwarded_ip: str | None = None,
        device_id: str | None = None,
    ) -> UUID:
        return await super().create_refresh_token_session(
            user_id,
            expires_at,
            user_agent=user_agent,
            forwarded_ip=forwarded_ip,
            device_id=device_id,
        )


async def test_default_settings_work_with_v010_repo_on_login_and_refresh() -> None:
    repo = _V010SessionRepo()
    svc, _, pw = _service(repo=repo)
    user = await _seed_user(repo, pw)

    tokens = await svc.login(
        UserLoginRequest(email=user.email, password='OldPassword1!'), CTX
    )
    refreshed = await svc.refresh(tokens['refresh_token'], CTX)
    assert refreshed['access_token']


# --- LIB-31: injectable clock ---


async def test_link_token_challenge_uses_injected_clock() -> None:
    repo = InMemoryEmailOtpRepository()
    t0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)
    now = [t0]

    code, token = await issue_challenge(
        repo, 'a@example.test', timedelta(minutes=5), clock=lambda: now[0]
    )
    now[0] = t0 + timedelta(minutes=6)

    assert await consume_code(
        repo, 'a@example.test', code, clock=lambda: now[0]
    ) is False

    # Reissue and test link token expiry with clock.
    _, token2 = await issue_challenge(
        repo, 'a@example.test', timedelta(minutes=5), clock=lambda: now[0]
    )
    now[0] = now[0] + timedelta(minutes=6)
    assert await redeem_link_token(repo, token2, clock=lambda: now[0]) is None


async def test_password_reset_service_uses_injected_clock() -> None:
    auth_repo = InMemoryAuthRepository()
    reset_repo = InMemoryPasswordResetRepository()
    email_provider = RecordingEmailProvider()
    pw = PasswordService()
    await _seed_user(auth_repo, pw, email='bob@example.test')

    t0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)
    now = [t0]
    svc = PasswordResetService(
        uow=StubUnitOfWork(auth=auth_repo, password_reset=reset_repo),
        email_provider=email_provider,
        password_service=pw,
        reset_lifetime=timedelta(minutes=5),
        clock=lambda: now[0],
    )

    await svc.request('bob@example.test')
    assert len(email_provider.sent) == 1
    # Advance clock past expiry.
    now[0] = t0 + timedelta(minutes=6)
    with pytest.raises(InvalidOtpException):
        await svc.reset('bob@example.test', '000000', 'NewPassword1!')


async def test_auth_service_refresh_uses_injected_clock() -> None:
    t0 = datetime.now(UTC)
    now = [t0]
    svc, repo, pw = _service(clock=lambda: now[0])
    user = await _seed_user(repo, pw)

    tokens = await svc.login(
        UserLoginRequest(email=user.email, password='OldPassword1!'), CTX
    )
    # Advance injected clock past the 60-minute refresh expiry.
    now[0] = t0 + timedelta(hours=2)
    with pytest.raises(InvalidTokenException):
        await svc.refresh(tokens['refresh_token'], CTX)


# --- LIB-32: OAuthIdentity.hosted_domain & email_authoritative ---


def test_oauth_identity_email_authoritative() -> None:
    assert (
        OAuthIdentity(
            account_id='1', email='a@gmail.com', email_verified=True
        ).email_authoritative
        is True
    )
    assert (
        OAuthIdentity(
            account_id='2', email='a@googlemail.com', email_verified=True
        ).email_authoritative
        is True
    )
    assert (
        OAuthIdentity(
            account_id='3',
            email='a@acme.com',
            email_verified=True,
            hosted_domain='acme.com',
        ).email_authoritative
        is True
    )
    assert (
        OAuthIdentity(
            account_id='4', email='a@acme.com', email_verified=True
        ).email_authoritative
        is False
    )
    assert (
        OAuthIdentity(
            account_id='5',
            email='a@gmail.com',
            email_verified=False,
            hosted_domain='gmail.com',
        ).email_authoritative
        is False
    )


class _StubGoogleHttp:
    def __init__(self, userinfo: dict[str, Any]) -> None:
        self._userinfo = userinfo

    async def post_form(
        self, url: str, data: dict[str, str], headers: dict[str, str] | None = None
    ) -> dict[str, Any]:
        return {'access_token': 'tok', 'expires_in': 3600}

    async def get_json(
        self, url: str, headers: dict[str, str] | None = None
    ) -> dict[str, Any]:
        return self._userinfo


async def test_google_provider_populates_hosted_domain() -> None:
    cfg = GoogleOAuthConfig(
        client_id='cid', client_secret='sec', redirect_uri='https://app/cb'
    )
    http = _StubGoogleHttp(
        {
            'sub': 'g-1',
            'email': 'u@acme.com',
            'email_verified': True,
            'hd': 'acme.com',
            'aud': 'cid',
            'iss': 'https://accounts.google.com',
        }
    )
    provider = GoogleOAuthProvider(cfg, http=http)

    ident_code = await provider.complete('auth-code')
    assert ident_code.hosted_domain == 'acme.com'
    assert ident_code.email_authoritative is True

    ident_id = await provider.verify_id_token('id-tok')
    assert ident_id.hosted_domain == 'acme.com'
    assert ident_id.email_authoritative is True


async def test_require_authoritative_oauth_email_refuses_non_authoritative() -> None:
    non_auth_provider = StaticOauthProvider(
        provider_name='google',
        identity=OAuthIdentity(
            account_id='g-99',
            email='user@custom-domain.test',
            email_verified=True,
            hosted_domain=None,
        ),
    )
    svc, _, _ = _service(
        oauth_providers=[non_auth_provider],
        require_authoritative_oauth_email=True,
    )

    with pytest.raises(AuthForbiddenException) as exc_info:
        await svc.oauth_callback('google', non_auth_provider.code, CTX)
    assert exc_info.value.details == {'code': 'OAUTH_EMAIL_NOT_AUTHORITATIVE'}


# --- LIB-33: public exports & version ---


def test_public_exports_and_version() -> None:
    assert __version__ == '0.2.1'
    assert set(volve_auth.__all__) >= {
        'PasswordHashConfig',
        'PasswordService',
        '__version__',
        'get_password_service',
    }
    assert isinstance(get_password_service(), PasswordService)
    assert PasswordHashConfig().time_cost >= 1
