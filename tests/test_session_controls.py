from datetime import UTC, datetime, timedelta
from typing import Literal
from uuid import UUID, uuid4

import pytest

from volve_auth.application.jwt_manager import JwtConfig, JWTManager
from volve_auth.application.request_context import RequestContext
from volve_auth.application.security_service import SecurityService
from volve_auth.application.service import AuthService
from volve_auth.domain.exceptions import (
    AccessTokenExpiredException,
    AccessTokenSessionRevokedException,
    AuthUnauthorizedException,
    IdentityDisabledException,
    IdentityNotFoundException,
    InvalidAccessTokenException,
    InvalidRefreshTokenException,
    InvalidTokenException,
    SecurityStampMismatchException,
    SessionExpiredException,
    SessionFingerprintMismatchException,
    SessionNotFoundException,
    SessionRevokedException,
    SessionUserInactiveException,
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


def _jwt_manager(
    *,
    access_token_minutes: int = 30,
    refresh_token_minutes: int = 60,
    absolute_session_minutes: int | None = None,
) -> JWTManager:
    return JWTManager(
        JwtConfig(
            secret_key='a' * 32,
            refresh_secret_key='b' * 32,
            access_token_minutes=access_token_minutes,
            refresh_token_minutes=refresh_token_minutes,
            absolute_session_minutes=absolute_session_minutes,
        )
    )


def _service(
    uow: StubUnitOfWork,
    jwt_manager: JWTManager | None = None,
    *,
    reuse_revocation: Literal['all_sessions', 'session_family'] = 'all_sessions',
    stable_session_id: bool = False,
    session_bound_access_tokens: bool = False,
    detailed_session_errors: bool = False,
) -> AuthService:
    return AuthService(
        uow=uow,
        password_service=PasswordService(),
        jwt_manager=jwt_manager or _jwt_manager(),
        email_provider=RecordingEmailProvider(),
        oauth_registry=OauthProviderRegistry(),
        reuse_revocation=reuse_revocation,
        stable_session_id=stable_session_id,
        session_bound_access_tokens=session_bound_access_tokens,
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
                email='alice@example.com',
                password='hash',
                is_active=is_active,
                is_email_verified=True,
            )
        )
        assert user.id is not None
        return user, user.id


@pytest.mark.asyncio
async def test_reuse_revocation_defaults_to_all_sessions() -> None:
    uow, _ = _uow()
    user, user_id = await _seed_user(uow)
    service = _service(uow)

    t1 = await service.start_session(user, _ctx('dev-1', 'ua-1'))
    _t2 = await service.start_session(user, _ctx('dev-2', 'ua-2'))

    await service.refresh(t1['refresh_token'], _ctx('dev-1', 'ua-1'))

    with pytest.raises(InvalidTokenException) as exc_info:
        await service.refresh(t1['refresh_token'], _ctx('dev-1', 'ua-1'))
    assert type(exc_info.value) is InvalidTokenException

    async with uow:
        assert await uow.auth.list_active_sessions(user_id) == []


@pytest.mark.asyncio
async def test_reuse_revocation_session_family_preserves_other_devices() -> None:
    uow, _ = _uow()
    user, user_id = await _seed_user(uow)
    original_stamp = user.security_stamp
    service = _service(uow, reuse_revocation='session_family')

    t1 = await service.start_session(user, _ctx('dev-1', 'ua-1'))
    t2 = await service.start_session(user, _ctx('dev-2', 'ua-2'))

    await service.refresh(t1['refresh_token'], _ctx('dev-1', 'ua-1'))

    with pytest.raises(InvalidTokenException):
        await service.refresh(t1['refresh_token'], _ctx('dev-1', 'ua-1'))

    async with uow:
        active = await uow.auth.list_active_sessions(user_id)
        refreshed_user = await uow.auth.find_by_id(user_id)
    assert len(active) == 1
    assert active[0].device_id == 'dev-2'
    assert refreshed_user is not None
    assert refreshed_user.security_stamp == original_stamp

    # Other device can still refresh cleanly.
    t2_next = await service.refresh(t2['refresh_token'], _ctx('dev-2', 'ua-2'))
    assert t2_next['access_token']


@pytest.mark.asyncio
async def test_stable_session_id_keeps_sid_across_rotations() -> None:
    uow, _ = _uow()
    user, _ = await _seed_user(uow)
    jwt_mgr = _jwt_manager()

    unstable = _service(uow, jwt_mgr, session_bound_access_tokens=True)
    u1 = await unstable.start_session(user, _ctx('dev-1'))
    u2 = await unstable.refresh(u1['refresh_token'], _ctx('dev-1'))
    assert jwt_mgr.decode_token(u1['access_token'])['sid'] != jwt_mgr.decode_token(
        u2['access_token']
    )['sid']

    stable = _service(
        uow, jwt_mgr, session_bound_access_tokens=True, stable_session_id=True
    )
    s1 = await stable.start_session(user, _ctx('dev-2'))
    s2 = await stable.refresh(s1['refresh_token'], _ctx('dev-2'))
    sid1 = jwt_mgr.decode_token(s1['access_token'])['sid']
    sid2 = jwt_mgr.decode_token(s2['access_token'])['sid']
    assert sid1 == sid2


@pytest.mark.asyncio
async def test_absolute_session_minutes_caps_lifetime_and_refuses() -> None:
    uow, repo = _uow()
    user, _ = await _seed_user(uow)
    jwt_mgr = _jwt_manager(
        access_token_minutes=30,
        refresh_token_minutes=60,
        absolute_session_minutes=10,
    )
    service = _service(uow, jwt_mgr, detailed_session_errors=True)

    tokens = await service.start_session(user, _ctx())
    assert tokens['refresh_expire_in'] <= 600

    # Backdate session_started_at past the 10-minute absolute cap.
    payload = jwt_mgr.decode_token(tokens['refresh_token'], is_refresh=True)
    row = repo._sessions[UUID(payload['jti'])]
    row.session_started_at = datetime.now(UTC) - timedelta(minutes=11)

    with pytest.raises(SessionExpiredException) as exc_info:
        await service.refresh(tokens['refresh_token'], _ctx())
    assert exc_info.value.code == 'session_expired'


@pytest.mark.asyncio
async def test_session_bound_access_tokens_enforced_by_security_service() -> None:
    uow, _ = _uow()
    user, _ = await _seed_user(uow)
    jwt_mgr = _jwt_manager()
    service = _service(
        uow, jwt_mgr, session_bound_access_tokens=True, stable_session_id=True
    )
    security = SecurityService(
        jwt_manager=jwt_mgr,
        uow=uow,
        session_bound_access_tokens=True,
        detailed_session_errors=True,
    )

    tokens = await service.start_session(user, _ctx())
    authed = await security.authenticate(tokens['access_token'])
    assert authed.id == user.id

    # Revoke the session via logout; the access token must now be rejected.
    await service.logout(tokens['refresh_token'])
    with pytest.raises(AccessTokenSessionRevokedException) as exc_info:
        await security.authenticate(tokens['access_token'])
    assert exc_info.value.code == 'session_revoked'

    # v0.1.0 default SecurityService ignores sid and succeeds (stamp unchanged).
    default_security = SecurityService(jwt_manager=jwt_mgr, uow=uow)
    assert (await default_security.authenticate(tokens['access_token'])).id == user.id


@pytest.mark.asyncio
async def test_detailed_session_errors_for_refresh_and_access_tokens() -> None:
    uow, repo = _uow()
    user, user_id = await _seed_user(uow)
    jwt_mgr = _jwt_manager()
    service = _service(uow, jwt_mgr, detailed_session_errors=True)
    security = SecurityService(
        jwt_manager=jwt_mgr, uow=uow, detailed_session_errors=True
    )

    # Malformed refresh token
    with pytest.raises(InvalidRefreshTokenException):
        await service.refresh('not-a-jwt', _ctx())

    # Unknown session id
    orphan = jwt_mgr.create_refresh_token(
        jwt_mgr.get_refresh_payload(
            user,
            _ctx().fingerprint,
            str(uuid4()),
            datetime.now(UTC) + timedelta(minutes=5),
            datetime.now(UTC),
        )
    )
    with pytest.raises(SessionNotFoundException):
        await service.refresh(orphan, _ctx())

    # Fingerprint mismatch
    tokens = await service.start_session(user, _ctx('dev-1'))
    with pytest.raises(SessionFingerprintMismatchException):
        await service.refresh(tokens['refresh_token'], _ctx('dev-other'))

    # Replay of revoked token
    with pytest.raises(SessionRevokedException):
        await service.refresh(tokens['refresh_token'], _ctx('dev-1'))

    # User disabled during refresh
    t2 = await service.start_session(user, _ctx('dev-1'))
    repo.users[user_id].is_active = False
    with pytest.raises(SessionUserInactiveException):
        await service.refresh(t2['refresh_token'], _ctx('dev-1'))

    # Access token detailed errors
    with pytest.raises(IdentityDisabledException):
        await security.authenticate(t2['access_token'])

    repo.users[user_id].is_active = True
    async with uow:
        await uow.auth.rotate_security_stamp(user_id)
    with pytest.raises(SecurityStampMismatchException):
        await security.authenticate(t2['access_token'])

    expired_access = jwt_mgr.create_access_token(
        jwt_mgr.get_access_payload(
            user,
            _ctx().fingerprint,
            datetime.now(UTC) - timedelta(minutes=1),
            datetime.now(UTC) - timedelta(minutes=2),
        ),
        datetime.now(UTC) - timedelta(minutes=1),
    )
    with pytest.raises(AccessTokenExpiredException):
        await security.authenticate(expired_access)

    with pytest.raises(InvalidAccessTokenException):
        await security.authenticate('bad.token.value')

    repo.users.clear()
    fresh_access, _ = service.create_access_token(user, _ctx().fingerprint)
    with pytest.raises(IdentityNotFoundException):
        await security.authenticate(fresh_access)

    # Default SecurityService collapses errors to base AuthUnauthorizedException.
    default_security = SecurityService(jwt_manager=jwt_mgr, uow=uow)
    with pytest.raises(AuthUnauthorizedException) as base_exc:
        await default_security.authenticate(fresh_access)
    assert type(base_exc.value) is AuthUnauthorizedException
