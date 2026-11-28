from datetime import UTC, datetime, timedelta
from typing import cast
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from support import FakeRegistry, SessionBoundUnitOfWork, jwt_manager

from volve_auth.application.oauth_identity import OAuthIdentity
from volve_auth.application.ports import (
    IEmailProvider,
    IOauthProvider,
)
from volve_auth.application.request_context import RequestContext
from volve_auth.application.service import AuthService
from volve_auth.domain.exceptions import InvalidTokenException
from volve_auth.domain.models import (
    Account,
    DeviceSession,
    OAuthProviderName,
    RefreshToken,
)
from volve_auth.internal.password_hasher import PasswordService
from volve_auth.testing import StubUnitOfWork


def _make_user(**overrides):
    from volve_auth.domain.models import User

    base: dict[str, object] = {
        'id': uuid4(),
        'email': 'auth@example.com',
        'password': 'hashed_password',
        'full_name': 'Auth User',
        'is_admin': False,
        'security_stamp': 'stamp-1',
        'is_email_verified': True,
    }
    base.update(overrides)
    full_name_obj = base.get('full_name')
    full_name = cast('str | None', full_name_obj)
    return User(
        id=base['id'],
        email=str(base['email']),
        password=str(base['password']),
        full_name=full_name,
        is_admin=bool(base['is_admin']),
        security_stamp=str(base['security_stamp']),
        is_email_verified=bool(base['is_email_verified']),
    )


@pytest.fixture
def mock_email_provider():
    return AsyncMock(spec=IEmailProvider)


@pytest.fixture
def mock_google_provider():
    provider = AsyncMock(spec=IOauthProvider)
    provider.provider_name = OAuthProviderName.GOOGLE
    provider.complete.return_value = OAuthIdentity(
        account_id='google-123',
        email='auth@example.com',
        name='Auth User',
        email_verified=True,
    )
    return provider


@pytest.fixture
def auth_service(mock_email_provider, mock_google_provider):
    repo = AsyncMock()
    repo.find_by_id.return_value = _make_user()
    registry = FakeRegistry(mock_google_provider)
    uow = StubUnitOfWork(auth=repo)

    return AuthService(
        uow=uow,
        password_service=PasswordService(),
        jwt_manager=jwt_manager(),
        email_provider=mock_email_provider,
        oauth_registry=registry,
    )


@pytest.mark.asyncio
async def test_oauth_callback_links_existing_user_account(
    auth_service, mock_google_provider
):
    """OAuth callback for a user that already exists by email links the account."""
    user = _make_user()
    auth_service.uow.auth.find_account_by_provider.return_value = None
    auth_service.uow.auth.find_by_email.return_value = user
    auth_service.uow.auth.save.return_value = user
    auth_service.uow.auth.create_refresh_token_session.return_value = uuid4()

    await auth_service.oauth_callback(
        provider=OAuthProviderName.GOOGLE,
        code='abc',
        context=RequestContext(user_agent='pytest', device_id='device-A'),
    )

    mock_google_provider.complete.assert_awaited_once_with('abc')
    auth_service.uow.auth.link_oauth_account.assert_awaited_once()
    kwargs = auth_service.uow.auth.link_oauth_account.await_args.kwargs
    assert kwargs['provider'] == OAuthProviderName.GOOGLE
    assert kwargs['provider_account_id'] == 'google-123'


@pytest.mark.asyncio
async def test_oauth_callback_links_unknown_account_to_existing_session(
    auth_service,
):
    """If an (provider, provider_account_id) row already exists, reuse the user."""
    linked_user = _make_user()
    account = Account(
        id=1,
        user_id=linked_user.id,
        provider=OAuthProviderName.GOOGLE,
        provider_account_id='google-123',
    )
    auth_service.uow.auth.find_account_by_provider.return_value = account
    auth_service.uow.auth.find_by_id.return_value = linked_user
    auth_service.uow.auth.create_refresh_token_session.return_value = uuid4()

    await auth_service.oauth_callback(
        provider=OAuthProviderName.GOOGLE,
        code='abc',
        context=RequestContext(user_agent='pytest'),
    )

    auth_service.uow.auth.link_oauth_account.assert_not_awaited()


@pytest.mark.asyncio
async def test_list_active_sessions_returns_repo_results(auth_service):
    expected = [
        DeviceSession(
            id=uuid4(),
            user_id=uuid4(),
            device_id='phone',
            created_at=datetime.now(UTC),
            expires_at=datetime.now(UTC) + timedelta(days=1),
        ),
        DeviceSession(
            id=uuid4(),
            user_id=uuid4(),
            device_id='laptop',
            created_at=datetime.now(UTC),
            expires_at=datetime.now(UTC) + timedelta(days=1),
        ),
    ]
    auth_service.uow.auth.list_active_sessions.return_value = expected

    user_id = uuid4()
    sessions = await auth_service.list_active_sessions(user_id)

    assert sessions == expected
    auth_service.uow.auth.list_active_sessions.assert_awaited_once_with(user_id)


@pytest.mark.asyncio
async def test_revoke_device_session_returns_repo_flag(auth_service):
    auth_service.uow.auth.revoke_device_session.return_value = True

    user_id = uuid4()
    session_id = uuid4()
    revoked = await auth_service.revoke_device_session(user_id, session_id)

    assert revoked is True
    auth_service.uow.auth.revoke_device_session.assert_awaited_once_with(
        user_id, session_id
    )


def _session_scoped_service(repository: AsyncMock) -> AuthService:
    """An ``AuthService`` whose unit of work has the real session lifecycle.

    A database unit of work binds its session on ``__aenter__`` and releases
    it on ``__aexit__``. Opening a scope inside another one therefore releases
    the session the outer scope still holds, and the outer exit raises
    ``NoOpenSessionError`` — which is exactly the condition this test pins, so
    the fake has to reproduce it rather than paper over it.
    """
    provider = AsyncMock(spec=IOauthProvider)
    provider.provider_name = OAuthProviderName.GOOGLE
    return AuthService(
        uow=SessionBoundUnitOfWork(auth=repository),
        password_service=PasswordService(),
        jwt_manager=jwt_manager(),
        email_provider=AsyncMock(spec=IEmailProvider),
        oauth_registry=FakeRegistry(provider),
    )


@pytest.mark.asyncio
async def test_refreshing_a_revoked_token_raises_an_invalid_session():
    """A revoked refresh token is refused as a session, not as a server error.

    Refusing a revoked token also revokes the user's remaining sessions. That
    revocation has to run inside the scope ``refresh`` already opened: nesting
    a second unit of work inside it releases the session the outer scope is
    still using, so the refusal would surface as ``NoOpenSessionError`` — a
    500 masking the 401 the caller is owed.
    """
    user = _make_user()
    jti = uuid4()
    repository = AsyncMock()
    repository.find_refresh_token_by_jti.return_value = RefreshToken(
        id=uuid4(),
        user_id=user.id,
        expires_at=datetime.now(UTC) + timedelta(days=1),
        revoked_at=datetime.now(UTC),
    )
    service = _session_scoped_service(repository)
    refresh_token = service.jwt_manager.create_refresh_token(
        service.jwt_manager.get_refresh_payload(
            user,
            'pytest-agent',
            str(jti),
            datetime.now(UTC) + timedelta(days=1),
            datetime.now(UTC),
        )
    )

    with pytest.raises(InvalidTokenException):
        await service.refresh(refresh_token, RequestContext(user_agent='pytest-agent'))

    repository.rotate_security_stamp.assert_awaited_once_with(user.id)
    repository.revoke_all_user_tokens.assert_awaited_once_with(user.id)


@pytest.mark.asyncio
async def test_refreshing_from_another_client_revokes_the_session_and_refuses():
    """A refresh token presented by a client it was not issued to is refused.

    The token's fingerprint is the hash of the signing-in client's headers; a
    refresh from other headers is a stolen token, so its session is ended.
    """
    user = _make_user()
    jti = uuid4()
    repository = AsyncMock()
    repository.find_refresh_token_by_jti.return_value = RefreshToken(
        id=uuid4(),
        user_id=user.id,
        expires_at=datetime.now(UTC) + timedelta(days=1),
        revoked_at=None,
    )
    service = _session_scoped_service(repository)
    refresh_token = service.jwt_manager.create_refresh_token(
        service.jwt_manager.get_refresh_payload(
            user,
            RequestContext(user_agent='original-agent').fingerprint,
            str(jti),
            datetime.now(UTC) + timedelta(days=1),
            datetime.now(UTC),
        )
    )

    with pytest.raises(InvalidTokenException):
        await service.refresh(refresh_token, RequestContext(user_agent='thief-agent'))

    repository.revoke_refresh_token_by_jti.assert_awaited_once_with(jti)
    repository.find_by_id.assert_not_awaited()
