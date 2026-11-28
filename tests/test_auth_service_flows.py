"""Unit tests for AuthService flows: register, login, refresh, sessions, OAuth."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import cast
from unittest.mock import AsyncMock
from uuid import UUID, uuid4

import pytest
from support import FakeRegistry, jwt_manager

from volve_auth.application.dtos import UserLoginRequest
from volve_auth.application.oauth_flow import OAuthState, encode_state
from volve_auth.application.oauth_identity import OAuthIdentity
from volve_auth.application.ports import (
    IEmailProvider,
    IOauthProvider,
    IOnboardingStatus,
)
from volve_auth.application.request_context import RequestContext
from volve_auth.application.service import AuthService
from volve_auth.domain.exceptions import (
    AuthBadRequestException,
    AuthUnauthorizedException,
    EmailNotVerifiedException,
    InvalidCredentialsException,
    InvalidTokenException,
    UserAlreadyExistsException,
)
from volve_auth.domain.models import (
    Account,
    OAuthProviderName,
    RefreshToken,
    User,
)
from volve_auth.internal.password_hasher import PasswordService
from volve_auth.testing import (
    RecordingEmailProvider,
    StaticOauthProvider,
    StubUnitOfWork,
)

PASSWORD = 'S3cret-pass!'
AGENT = 'pytest-agent'


def _user(**overrides: object) -> User:
    fields: dict[str, object] = {
        'id': uuid4(),
        'email': 'flow@example.com',
        'password': PasswordService().hash_password(PASSWORD),
        'full_name': 'Flow User',
        'security_stamp': 'stamp-1',
        'is_email_verified': True,
    }
    fields.update(overrides)
    return User(
        id=cast('UUID | None', fields['id']),
        email=str(fields['email']),
        password=str(fields['password']),
        full_name=cast('str | None', fields['full_name']),
        security_stamp=str(fields['security_stamp']),
        is_email_verified=bool(fields['is_email_verified']),
    )


def _ctx(ip: str | None = None, device_id: str | None = None) -> RequestContext:
    return RequestContext(user_agent=AGENT, client_ip=ip, device_id=device_id)


def _service(
    provider_info: dict[str, object] | None = None,
    onboarding: IOnboardingStatus | None = None,
) -> AuthService:
    provider = AsyncMock(spec=IOauthProvider)
    provider.provider_name = OAuthProviderName.GOOGLE
    info = provider_info or {
        'id': 'g-1',
        'email': 'flow@example.com',
        'name': 'Flow User',
    }
    provider.complete.return_value = OAuthIdentity(
        account_id=str(info.get('id', '')),
        email=str(info.get('email', '')),
        name=cast('str | None', info.get('name')),
        email_verified=bool(info.get('email_verified', True)),
        access_token=cast('str | None', info.get('access_token')),
        expires_in=cast('int | None', info.get('expires_at')),
    )
    repo = AsyncMock()
    repo.create_refresh_token_session.return_value = uuid4()
    return AuthService(
        uow=StubUnitOfWork(auth=repo),
        password_service=PasswordService(),
        jwt_manager=jwt_manager(),
        email_provider=AsyncMock(spec=IEmailProvider),
        oauth_registry=FakeRegistry(provider),
        onboarding=onboarding,
    )


def _repo(service: AuthService) -> AsyncMock:
    return cast(AsyncMock, service.uow.auth)


def _refresh_token(
    service: AuthService, user: User, jti: UUID, fingerprint: str
) -> str:
    manager = service.jwt_manager
    return manager.create_refresh_token(
        manager.get_refresh_payload(
            user,
            fingerprint,
            str(jti),
            datetime.now(UTC) + timedelta(days=1),
            datetime.now(UTC),
        )
    )


def _stored_token(user: User, **overrides: object) -> RefreshToken:
    return RefreshToken(
        id=uuid4(),
        user_id=cast(UUID, user.id),
        expires_at=cast(
            datetime, overrides.get('expires_at', datetime.now(UTC) + timedelta(days=1))
        ),
        revoked_at=cast('datetime | None', overrides.get('revoked_at')),
    )


@pytest.mark.asyncio
async def test_register_saves_user_with_hashed_password() -> None:
    service = _service()
    repo = _repo(service)
    repo.exists_by_email.return_value = False
    repo.save.side_effect = lambda user: user

    saved = await service.register('new@example.com', PASSWORD, 'New')

    assert saved.email == 'new@example.com'
    assert saved.password != PASSWORD
    assert saved.is_email_verified is False


@pytest.mark.asyncio
async def test_register_rejects_existing_email() -> None:
    service = _service()
    _repo(service).exists_by_email.return_value = True
    with pytest.raises(UserAlreadyExistsException):
        await service.register('flow@example.com', PASSWORD)


@pytest.mark.asyncio
async def test_login_returns_tokens_and_onboarding_flag() -> None:
    onboarding = AsyncMock(spec=IOnboardingStatus)
    onboarding.is_required.return_value = True
    service = _service(onboarding=onboarding)
    user = _user()
    _repo(service).find_by_email.return_value = user

    tokens = await service.login(
        UserLoginRequest(email=user.email, password=PASSWORD),
        _ctx(' 10.0.0.1 ', 'dev-1'),
    )

    assert tokens['token_type'] == 'bearer'
    assert tokens['onboarding_required'] is True
    session_kwargs = _repo(service).create_refresh_token_session.await_args.kwargs
    assert session_kwargs['forwarded_ip'] == '10.0.0.1'
    assert session_kwargs['device_id'] == 'dev-1'


@pytest.mark.asyncio
async def test_login_unknown_email_is_refused() -> None:
    service = _service()
    _repo(service).find_by_email.return_value = None
    with pytest.raises(InvalidCredentialsException):
        await service.login(
            UserLoginRequest(email='x@example.com', password='password1'), _ctx()
        )


@pytest.mark.asyncio
async def test_login_wrong_password_is_refused() -> None:
    service = _service()
    user = _user()
    _repo(service).find_by_email.return_value = user
    with pytest.raises(InvalidCredentialsException):
        await service.login(
            UserLoginRequest(email=user.email, password='wrong-pass'), _ctx()
        )


@pytest.mark.asyncio
async def test_login_user_without_id_is_refused() -> None:
    service = _service()
    user = _user(id=None)
    _repo(service).find_by_email.return_value = user
    with pytest.raises(InvalidCredentialsException):
        await service.login(
            UserLoginRequest(email=user.email, password=PASSWORD), _ctx()
        )


@pytest.mark.asyncio
async def test_login_unverified_email_is_refused_after_password_check() -> None:
    service = _service()
    user = _user(is_email_verified=False)
    _repo(service).find_by_email.return_value = user
    with pytest.raises(EmailNotVerifiedException):
        await service.login(
            UserLoginRequest(email=user.email, password=PASSWORD), _ctx()
        )


@pytest.mark.asyncio
async def test_refresh_rotates_tokens_for_the_same_client() -> None:
    service = _service()
    user = _user()
    jti = uuid4()
    repo = _repo(service)
    repo.find_refresh_token_by_jti.return_value = _stored_token(user)
    repo.find_by_id.return_value = user
    token = _refresh_token(service, user, jti, _ctx(device_id='d1').fingerprint)

    tokens = await service.refresh(token, _ctx('1.2.3.4', 'd1'))

    repo.revoke_refresh_token_by_jti.assert_awaited_once_with(jti)
    assert tokens['refresh_token'] != token
    assert tokens['access_token']


@pytest.mark.asyncio
async def test_refresh_for_missing_user_is_refused() -> None:
    service = _service()
    user = _user()
    repo = _repo(service)
    repo.find_refresh_token_by_jti.return_value = _stored_token(user)
    repo.find_by_id.return_value = None
    token = _refresh_token(service, user, uuid4(), _ctx().fingerprint)

    with pytest.raises(InvalidTokenException):
        await service.refresh(token, _ctx())


@pytest.mark.asyncio
async def test_refresh_unknown_session_is_refused() -> None:
    service = _service()
    user = _user()
    _repo(service).find_refresh_token_by_jti.return_value = None
    token = _refresh_token(service, user, uuid4(), _ctx().fingerprint)

    with pytest.raises(InvalidTokenException):
        await service.refresh(token, _ctx())


@pytest.mark.asyncio
async def test_refresh_expired_session_is_refused() -> None:
    service = _service()
    user = _user()
    _repo(service).find_refresh_token_by_jti.return_value = _stored_token(
        user, expires_at=datetime.now(UTC) - timedelta(seconds=1)
    )
    token = _refresh_token(service, user, uuid4(), _ctx().fingerprint)

    with pytest.raises(InvalidTokenException):
        await service.refresh(token, _ctx())


@pytest.mark.asyncio
async def test_refresh_garbage_token_is_refused() -> None:
    service = _service()
    with pytest.raises(InvalidTokenException):
        await service.refresh('not-a-jwt', _ctx())


@pytest.mark.asyncio
async def test_revoke_all_sessions_rotates_stamp_and_revokes_tokens() -> None:
    service = _service()
    user_id = uuid4()
    await service.revoke_all_sessions(user_id)
    repo = _repo(service)
    repo.rotate_security_stamp.assert_awaited_once_with(user_id)
    repo.revoke_all_user_tokens.assert_awaited_once_with(user_id)


@pytest.mark.asyncio
async def test_change_password_rotates_and_keeps_callers_session() -> None:
    service = _service()
    user = _user()
    keep = uuid4()
    repo = _repo(service)
    repo.find_by_id.return_value = user
    repo.find_session_by_client.return_value = keep

    await service.change_password(
        cast(UUID, user.id), PASSWORD, 'N3w-pass-word!', AGENT
    )

    repo.update_password.assert_awaited_once()
    repo.rotate_security_stamp.assert_awaited_once_with(user.id)
    repo.revoke_other_user_tokens.assert_awaited_once_with(user.id, keep)


@pytest.mark.asyncio
async def test_change_password_unknown_user_is_unauthorized() -> None:
    service = _service()
    _repo(service).find_by_id.return_value = None
    with pytest.raises(AuthUnauthorizedException):
        await service.change_password(uuid4(), PASSWORD, 'x', AGENT)


@pytest.mark.asyncio
async def test_change_password_wrong_current_password_is_refused() -> None:
    service = _service()
    user = _user()
    _repo(service).find_by_id.return_value = user
    with pytest.raises(InvalidCredentialsException):
        await service.change_password(cast(UUID, user.id), 'nope-nope', 'x', AGENT)


@pytest.mark.asyncio
async def test_change_password_without_known_session_is_bad_request() -> None:
    service = _service()
    user = _user()
    repo = _repo(service)
    repo.find_by_id.return_value = user
    repo.find_session_by_client.return_value = None
    with pytest.raises(AuthBadRequestException):
        await service.change_password(cast(UUID, user.id), PASSWORD, 'x', AGENT)
    repo.update_password.assert_not_awaited()


@pytest.mark.asyncio
async def test_start_session_issues_tokens_with_onboarding_flag() -> None:
    onboarding = AsyncMock(spec=IOnboardingStatus)
    onboarding.is_required.return_value = False
    service = _service(onboarding=onboarding)
    user = _user()

    tokens = await service.start_session(user, _ctx('9.9.9.9', 'dev'))

    assert tokens['onboarding_required'] is False
    onboarding.is_required.assert_awaited_once_with(user.id)


@pytest.mark.asyncio
async def test_oauth_callback_rejects_payload_without_email_or_id() -> None:
    service = _service({'id': 'g-1'})
    with pytest.raises(InvalidTokenException):
        await service.oauth_callback(OAuthProviderName.GOOGLE, 'c', _ctx())


@pytest.mark.asyncio
async def test_oauth_callback_linked_account_with_missing_user_is_refused() -> None:
    service = _service()
    repo = _repo(service)
    repo.find_account_by_provider.return_value = Account(
        id=1,
        user_id=uuid4(),
        provider=OAuthProviderName.GOOGLE,
        provider_account_id='g-1',
    )
    repo.find_by_id.return_value = None
    with pytest.raises(InvalidTokenException):
        await service.oauth_callback(OAuthProviderName.GOOGLE, 'c', _ctx())


@pytest.mark.asyncio
async def test_oauth_callback_unverified_existing_user_loses_password() -> None:
    service = _service(
        {
            'id': 'g-1',
            'email': 'flow@example.com',
            'expires_at': 1_900_000_000,
            'access_token': 'at',
        }
    )
    user = _user(is_email_verified=False)
    repo = _repo(service)
    repo.find_account_by_provider.return_value = None
    repo.find_by_email.return_value = user
    repo.save.side_effect = lambda saved: saved

    await service.oauth_callback(OAuthProviderName.GOOGLE, 'c', _ctx())

    assert user.password == ''
    assert user.is_email_verified is True
    assert user.security_stamp != 'stamp-1'
    link_kwargs = repo.link_oauth_account.await_args.kwargs
    assert link_kwargs['expires_at'] == datetime.fromtimestamp(1_900_000_000, tz=UTC)
    assert link_kwargs['access_token'] == 'at'


@pytest.mark.asyncio
async def test_oauth_callback_creates_user_when_email_is_new() -> None:
    service = _service()
    repo = _repo(service)
    repo.find_account_by_provider.return_value = None
    repo.find_by_email.return_value = None
    created = _user(email='flow@example.com')
    repo.save.return_value = created

    await service.oauth_callback(OAuthProviderName.GOOGLE, 'c', _ctx('8.8.8.8'))

    saved_user = repo.save.await_args.args[0]
    assert saved_user.password == ''
    assert saved_user.is_email_verified is True
    repo.link_oauth_account.assert_awaited_once()


@pytest.mark.asyncio
async def test_oauth_callback_save_without_id_is_refused() -> None:
    service = _service()
    repo = _repo(service)
    repo.find_account_by_provider.return_value = None
    repo.find_by_email.return_value = None
    repo.save.return_value = _user(id=None)
    with pytest.raises(InvalidTokenException):
        await service.oauth_callback(OAuthProviderName.GOOGLE, 'c', _ctx())


def test_begin_oauth_asks_the_provider_for_the_consent_url() -> None:
    provider = StaticOauthProvider(
        OAuthIdentity(account_id='g-1', email='a@b.co'),
        provider_name=OAuthProviderName.GOOGLE,
    )
    service = AuthService(
        uow=StubUnitOfWork(),
        password_service=PasswordService(),
        jwt_manager=jwt_manager(),
        email_provider=RecordingEmailProvider(),
        oauth_registry=FakeRegistry(provider),
    )
    state = OAuthState(nonce='n')

    url = service.begin_oauth(OAuthProviderName.GOOGLE, state)

    assert url == provider.begin(encode_state(state))
    assert 'state=' in url


@pytest.mark.asyncio
async def test_logout_revokes_the_refresh_token_session() -> None:
    service = _service()
    user = _user()
    jti = uuid4()
    token = _refresh_token(service, user, jti, 'fp')

    await service.logout(token)

    _repo(service).revoke_refresh_token_by_jti.assert_awaited_once_with(jti)


@pytest.mark.asyncio
async def test_logout_swallows_invalid_tokens() -> None:
    service = _service()
    await service.logout('garbage')
    _repo(service).revoke_refresh_token_by_jti.assert_not_awaited()
