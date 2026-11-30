from typing import Literal
from uuid import UUID, uuid4

import pytest

from volve_auth.application.config import AuthConfig
from volve_auth.application.cookies import (
    clear_refresh_cookie,
    refresh_cookie,
    require_csrf_header,
)
from volve_auth.application.jwt_manager import JwtConfig, JWTManager
from volve_auth.application.request_context import RequestContext
from volve_auth.application.service import AuthService
from volve_auth.domain.exceptions import (
    AccountDisabledException,
    AuthForbiddenException,
    InvalidTokenException,
    SessionFingerprintMismatchException,
)
from volve_auth.domain.models import User
from volve_auth.internal.password_hasher import PasswordService
from volve_auth.sso.registry import OauthProviderRegistry
from volve_auth.testing import (
    InMemoryAuthRepository,
    RecordingEmailProvider,
    StubUnitOfWork,
)


def _uow() -> tuple[StubUnitOfWork, InMemoryAuthRepository]:
    repo = InMemoryAuthRepository()
    return StubUnitOfWork(auth=repo), repo


def _service(
    uow: StubUnitOfWork,
    *,
    revoke_on_blocked_user: bool = False,
    fingerprint_policy: Literal['revoke', 'refuse', 'ignore'] = 'revoke',
    start_session_requires_active: bool = False,
    detailed_session_errors: bool = False,
) -> AuthService:
    return AuthService(
        uow=uow,
        password_service=PasswordService(),
        jwt_manager=JWTManager(
            JwtConfig(secret_key='a' * 32, refresh_secret_key='b' * 32)
        ),
        email_provider=RecordingEmailProvider(),
        oauth_registry=OauthProviderRegistry(),
        revoke_on_blocked_user=revoke_on_blocked_user,
        fingerprint_policy=fingerprint_policy,
        start_session_requires_active=start_session_requires_active,
        detailed_session_errors=detailed_session_errors,
    )


def _ctx(device_id: str = 'dev-1', user_agent: str = 'ua-1') -> RequestContext:
    return RequestContext(
        user_agent=user_agent, client_ip='127.0.0.1', device_id=device_id
    )


async def _seed_user(
    uow: StubUnitOfWork, *, is_active: bool = True
) -> tuple[User, UUID]:
    async with uow:
        user = await uow.auth.save(
            User(
                id=uuid4(),
                email='bob@example.com',
                password='hash',
                is_active=is_active,
                is_email_verified=True,
            )
        )
        assert user.id is not None
        return user, user.id


@pytest.mark.asyncio
async def test_revoke_on_blocked_user_revokes_only_when_enabled() -> None:
    uow1, repo1 = _uow()
    user1, uid1 = await _seed_user(uow1)
    default_svc = _service(uow1)
    t1 = await default_svc.start_session(user1, _ctx())
    repo1.users[uid1].is_active = False
    with pytest.raises(InvalidTokenException):
        await default_svc.refresh(t1['refresh_token'], _ctx())
    async with uow1:
        assert len(await uow1.auth.list_active_sessions(uid1)) == 1

    uow2, repo2 = _uow()
    user2, uid2 = await _seed_user(uow2)
    strict_svc = _service(uow2, revoke_on_blocked_user=True)
    t2 = await strict_svc.start_session(user2, _ctx())
    repo2.users[uid2].is_active = False
    with pytest.raises(InvalidTokenException):
        await strict_svc.refresh(t2['refresh_token'], _ctx())
    async with uow2:
        assert await uow2.auth.list_active_sessions(uid2) == []


@pytest.mark.asyncio
async def test_fingerprint_policy_revoke_refuse_and_ignore() -> None:
    # 'revoke' (default): mismatch revokes the session
    uow_rev, _ = _uow()
    user_rev, _ = await _seed_user(uow_rev)
    svc_rev = _service(uow_rev, fingerprint_policy='revoke')
    t_rev = await svc_rev.start_session(user_rev, _ctx('dev-1'))
    with pytest.raises(InvalidTokenException):
        await svc_rev.refresh(t_rev['refresh_token'], _ctx('dev-other'))
    with pytest.raises(InvalidTokenException):
        await svc_rev.refresh(t_rev['refresh_token'], _ctx('dev-1'))

    # 'refuse': mismatch refuses without revoking
    uow_ref, _ = _uow()
    user_ref, _ = await _seed_user(uow_ref)
    svc_ref = _service(
        uow_ref, fingerprint_policy='refuse', detailed_session_errors=True
    )
    t_ref = await svc_ref.start_session(user_ref, _ctx('dev-1'))
    with pytest.raises(SessionFingerprintMismatchException):
        await svc_ref.refresh(t_ref['refresh_token'], _ctx('dev-other'))
    refreshed = await svc_ref.refresh(t_ref['refresh_token'], _ctx('dev-1'))
    assert refreshed['access_token']

    # 'ignore': mismatch succeeds
    uow_ign, _ = _uow()
    user_ign, _ = await _seed_user(uow_ign)
    svc_ign = _service(uow_ign, fingerprint_policy='ignore')
    t_ign = await svc_ign.start_session(user_ign, _ctx('dev-1'))
    ignored = await svc_ign.refresh(t_ign['refresh_token'], _ctx('dev-other'))
    assert ignored['access_token']


@pytest.mark.asyncio
async def test_start_session_requires_active_flag() -> None:
    uow, _ = _uow()
    inactive_user, _ = await _seed_user(uow, is_active=False)

    default_svc = _service(uow)
    tokens = await default_svc.start_session(inactive_user, _ctx())
    assert tokens['access_token']

    strict_svc = _service(uow, start_session_requires_active=True)
    with pytest.raises(AccountDisabledException):
        await strict_svc.start_session(inactive_user, _ctx())


def test_configurable_cookie_name_path_and_strict_samesite() -> None:
    default_cfg = AuthConfig()
    default_spec = refresh_cookie(default_cfg, 'tok', 300)
    assert (default_spec.key, default_spec.path, default_spec.samesite) == (
        'refresh_token',
        '/',
        'lax',
    )

    custom_cfg = AuthConfig(
        cookie_name='__Host-refresh',
        cookie_path='/auth/refresh',
        cookie_samesite='strict',
        cookie_secure=True,
    )
    set_spec = refresh_cookie(custom_cfg, 'tok', 300)
    assert (set_spec.key, set_spec.path, set_spec.samesite) == (
        '__Host-refresh',
        '/auth/refresh',
        'strict',
    )
    clr_spec = clear_refresh_cookie(custom_cfg)
    assert clr_spec.is_deletion is True
    assert (clr_spec.key, clr_spec.path, clr_spec.samesite) == (
        '__Host-refresh',
        '/auth/refresh',
        'strict',
    )


def test_require_csrf_header_validation() -> None:
    require_csrf_header({'x-requested-with': 'XMLHttpRequest'})
    require_csrf_header(
        {'X-CSRF-Token': 'secret'},
        header_name='X-CSRF-Token',
        expected_value='secret',
    )

    with pytest.raises(AuthForbiddenException):
        require_csrf_header({})

    with pytest.raises(AuthForbiddenException):
        require_csrf_header({'X-Requested-With': '   '})

    with pytest.raises(AuthForbiddenException):
        require_csrf_header(
            {'X-CSRF-Token': 'wrong'},
            header_name='X-CSRF-Token',
            expected_value='secret',
        )
