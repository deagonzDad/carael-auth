"""What ``change_password`` refuses, and what it does once it agrees.

The refusals carry more weight than the success. Both of them run before
anything is written, so a change that is turned down has to leave the account
exactly as it was: the old password in place and every session still live. The
fake records each write separately, which is the only way an assertion can
check for the *absence* of one.

The client pair decides which session survives, so the session rows stand in
for what the repository returns: the newest row for that ``(User-Agent,
X-Device-Id)`` pair whatever its state. A token minted before the last refresh
outlives the row it came from, and the caller holding it is the one to keep
signed in.

An accepted change rotates the security stamp as well as ending the other rows,
because the stamp is the only thing that invalidates an access token that has
already been issued. The tests below check that against real tokens and a real
``SecurityService``: a stale token is refused, and one minted afterwards is not.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import TracebackType
from typing import cast
from uuid import UUID, uuid4

import pytest
from support import jwt_manager

from volve_auth.application.ports import AuthUnitOfWork as AuthUowPort
from volve_auth.application.ports import (
    IEmailProvider,
    IOauthProvider,
    IOauthProviderRegistry,
)
from volve_auth.application.security_service import SecurityService
from volve_auth.application.service import AuthService
from volve_auth.domain.exceptions import (
    AuthBadRequestException,
    AuthUnauthorizedException,
    InvalidCredentialsException,
    PasswordNotSetException,
)
from volve_auth.domain.models import DeviceSession, ProviderName, User
from volve_auth.internal.password_hasher import PasswordService
from volve_auth.testing import StubScope

USER_AGENT = 'pytest-client/1.0'
DEVICE_ID = 'device-a'
OTHER_AGENT = 'another-client/2.0'
EMAIL = 'owner@example.com'
OLD_PASSWORD = 'the-old-password'
NEW_PASSWORD = 'a-brand-new-secret'


class _Mailbox(IEmailProvider):
    def __init__(self) -> None:
        self.recipients: list[str] = []

    async def send_email(self, recipient: str, subject: str, body: str) -> None:
        self.recipients.append(recipient)


class _NoProviders(IOauthProviderRegistry):
    def get(self, provider: ProviderName) -> IOauthProvider:
        raise NotImplementedError(provider)

    def list_providers(self) -> list[ProviderName]:
        return []


class _AuthRepository:
    def __init__(self, user: User | None, sessions: list[DeviceSession]) -> None:
        self.user = user
        self.sessions = sessions
        self.refuse_revocations = False
        self.stamp_before: str | None = None
        self.passwords_stored: list[tuple[UUID, str, datetime | None]] = []
        self.revoked_others: list[tuple[UUID, UUID]] = []
        self.stamps_rotated: list[UUID] = []
        self.every_token_revoked: list[UUID] = []

    async def find_by_id(self, user_id: UUID | str) -> User | None:
        return self.user if self.user is not None and self._is(user_id) else None

    async def find_by_id_with_permissions(
        self, user_id: UUID | str, org_id: UUID | None = None
    ) -> User | None:
        return await self.find_by_id(user_id)

    def _is(self, user_id: UUID | str) -> bool:
        """Match the way the column does.

        The access token carries its subject as a string and the validator
        casts rather than parses it, so a lookup arrives here as text; a UUID
        column answers that the same as the UUID it names.
        """
        wanted = UUID(str(user_id))
        return self.user is not None and self.user.id == wanted

    async def find_session_by_client(
        self,
        user_id: UUID,
        user_agent: str | None,
        device_id: str | None,
    ) -> UUID | None:
        matches = [
            session
            for session in self.sessions
            if session.user_id == user_id
            and session.user_agent == user_agent
            and session.device_id == device_id
        ]
        return matches[-1].id if matches else None

    async def update_password(
        self,
        user_id: UUID,
        hashed_password: str,
        changed_at: datetime | None = None,
    ) -> None:
        self.passwords_stored.append((user_id, hashed_password, changed_at))

    async def revoke_other_user_tokens(
        self, user_id: UUID, keep_session_id: UUID
    ) -> None:
        if self.refuse_revocations:
            raise ConnectionError('the session rows could not be written')
        self.revoked_others.append((user_id, keep_session_id))

    async def rotate_security_stamp(self, user_id: UUID) -> None:
        self.stamps_rotated.append(user_id)
        if self.user is not None:
            self.stamp_before = self.user.security_stamp
            self.user.security_stamp = uuid4().hex

    async def revoke_all_user_tokens(self, user_id: UUID) -> None:
        self.every_token_revoked.append(user_id)

    def unwind(self) -> None:
        """What the real unit of work does when the transaction is rolled back.

        A fake holds plain objects, so it has to put them back itself: the
        point of the test is that a half-applied change leaves no trace.
        """
        self.passwords_stored.clear()
        self.revoked_others.clear()
        self.stamps_rotated.clear()
        self.every_token_revoked.clear()
        if self.user is not None and self.stamp_before is not None:
            self.user.security_stamp = self.stamp_before
            self.stamp_before = None


def _user(**overrides: object) -> User:
    fields: dict[str, object] = {
        'id': uuid4(),
        'email': EMAIL,
        'password': PasswordService().hash_password(OLD_PASSWORD),
        'is_active': True,
        'is_email_verified': True,
    }
    fields.update(overrides)
    return User(
        id=fields['id'],
        email=fields['email'],
        password=fields['password'],
        is_active=fields['is_active'],
        is_email_verified=fields['is_email_verified'],
        google_id=cast('str | None', fields.get('google_id')),
    )


def _session(
    user_id: UUID,
    *,
    user_agent: str | None = USER_AGENT,
    device_id: str | None = DEVICE_ID,
    revoked: bool = False,
) -> DeviceSession:
    return DeviceSession(
        id=uuid4(),
        user_id=user_id,
        user_agent=user_agent,
        device_id=device_id,
        revoked_at=datetime.now(UTC) if revoked else None,
        expires_at=datetime.now(UTC) + timedelta(hours=1),
    )


class _Uow(StubScope):
    """Rolls the fake back the way a database unit of work would.

    The repositories it hands out are plain objects, so nothing here is undone
    for free: a change that raised halfway has to be unwound by hand or the test
    would read a state the database could never be left in.
    """

    def __init__(self, auth: _AuthRepository) -> None:
        super().__init__()
        self.auth = auth

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        if exc_type is not None:
            self.auth.unwind()
            await self.rollback()
            return
        await self.commit()


def _build(
    user: User | None, sessions: list[DeviceSession]
) -> tuple[AuthService, _AuthRepository]:
    repository = _AuthRepository(user, sessions)
    service = AuthService(
        uow=cast(AuthUowPort, _Uow(repository)),
        password_service=PasswordService(),
        jwt_manager=jwt_manager(),
        email_provider=_Mailbox(),
        oauth_registry=_NoProviders(),
    )
    return service, repository


@pytest.mark.asyncio
async def test_a_known_client_changes_the_password_and_keeps_its_own_session() -> None:
    user = _user()
    session = _session(cast('UUID', user.id))
    service, repository = _build(user, [session])

    await service.change_password(
        cast('UUID', user.id), OLD_PASSWORD, NEW_PASSWORD, USER_AGENT, DEVICE_ID
    )

    assert len(repository.passwords_stored) == 1
    stored_user_id, hashed, changed_at = repository.passwords_stored[0]
    assert PasswordService().verify_password(hashed, NEW_PASSWORD)
    assert stored_user_id == user.id
    assert isinstance(changed_at, datetime) and changed_at.tzinfo is not None
    assert repository.revoked_others == [(user.id, session.id)]
    # The stamp is rotated, and it is the only thing that invalidates an access
    # token that has already been issued: validation matches the token against
    # the stamp and never against a session row, so revoking rows alone left a
    # stolen token working until it expired. The caller's own access token dies
    # with the rotation, and that is by design — their refresh row survives and
    # the refresh path never reads the stamp, so the next refresh mints a pair
    # against the new one and they are back without a login screen.
    assert repository.stamps_rotated == [user.id]
    # Still not the revoke-all path: the caller's own row is left alone.
    assert repository.every_token_revoked == []


@pytest.mark.asyncio
async def test_a_wrong_current_password_leaves_the_old_one_in_place() -> None:
    user = _user()
    service, repository = _build(user, [_session(cast('UUID', user.id))])

    with pytest.raises(InvalidCredentialsException):
        await service.change_password(
            cast('UUID', user.id),
            'not-the-old-password',
            NEW_PASSWORD,
            USER_AGENT,
            DEVICE_ID,
        )

    assert repository.passwords_stored == []
    assert repository.revoked_others == []
    assert PasswordService().verify_password(user.password, OLD_PASSWORD)


@pytest.mark.asyncio
async def test_an_account_without_a_password_is_told_to_use_the_code_flow() -> None:
    """A signed-in SSO-only account has nothing to compare a password with.

    The caller is already authenticated and only asks about its own account, so
    nothing is enumerated by saying so. It is told to prove mailbox ownership
    with a code instead, and nothing is written. A wrong password on an account
    that has one is still the ordinary credentials error.
    """
    google_only = _user(password='', google_id='google-123')
    service, repository = _build(google_only, [_session(cast('UUID', google_only.id))])
    with pytest.raises(PasswordNotSetException):
        await service.change_password(
            cast('UUID', google_only.id),
            'anything',
            NEW_PASSWORD,
            USER_AGENT,
            DEVICE_ID,
        )
    assert repository.passwords_stored == []

    with_password = _user()
    service, repository = _build(
        with_password, [_session(cast('UUID', with_password.id))]
    )
    with pytest.raises(InvalidCredentialsException):
        await service.change_password(
            cast('UUID', with_password.id), 'wrong', NEW_PASSWORD, USER_AGENT, DEVICE_ID
        )
    assert repository.passwords_stored == []


@pytest.mark.asyncio
async def test_a_client_the_account_never_signed_in_from_is_refused() -> None:
    """The headers are the only thing that says which session is calling.

    A request whose ``User-Agent`` differs from the one the session was opened
    with resolves to no session, and a change it cannot attribute is one it
    must not perform: keeping none would sign the caller out, keeping an
    arbitrary one would hand the account to somebody else.
    """
    user = _user()
    service, repository = _build(user, [_session(cast('UUID', user.id))])

    with pytest.raises(AuthBadRequestException):
        await service.change_password(
            cast('UUID', user.id), OLD_PASSWORD, NEW_PASSWORD, OTHER_AGENT, DEVICE_ID
        )

    assert repository.passwords_stored == []
    assert repository.revoked_others == []
    assert PasswordService().verify_password(user.password, OLD_PASSWORD)


@pytest.mark.asyncio
async def test_a_request_without_the_login_headers_is_refused() -> None:
    user = _user()
    service, repository = _build(user, [_session(cast('UUID', user.id))])

    with pytest.raises(AuthBadRequestException):
        await service.change_password(
            cast('UUID', user.id), OLD_PASSWORD, NEW_PASSWORD, None, None
        )

    assert repository.passwords_stored == []


@pytest.mark.asyncio
async def test_a_revoked_session_row_is_still_the_one_that_survives() -> None:
    """The newest row for the client wins whatever its state.

    It reads revoked here because that is what the row looks like after a
    refresh, and it is the session whose token the caller is holding. Filtering
    the lookup to live rows would resolve them to nothing and sign them out of
    the change they just asked for.
    """
    user = _user()
    older = _session(cast('UUID', user.id))
    newest = _session(cast('UUID', user.id), revoked=True)
    service, repository = _build(user, [older, newest])

    await service.change_password(
        cast('UUID', user.id), OLD_PASSWORD, NEW_PASSWORD, USER_AGENT, DEVICE_ID
    )

    assert repository.revoked_others == [(user.id, newest.id)]


@pytest.mark.asyncio
async def test_only_the_matching_client_is_kept() -> None:
    user = _user()
    mine = _session(cast('UUID', user.id))
    theirs = _session(
        cast('UUID', user.id), user_agent=OTHER_AGENT, device_id='device-b'
    )
    service, repository = _build(user, [theirs, mine])

    await service.change_password(
        cast('UUID', user.id), OLD_PASSWORD, NEW_PASSWORD, USER_AGENT, DEVICE_ID
    )

    assert repository.revoked_others == [(user.id, mine.id)]


@pytest.mark.asyncio
async def test_an_account_the_caller_does_not_exist_for_is_refused() -> None:
    service, repository = _build(None, [])

    with pytest.raises(AuthUnauthorizedException):
        await service.change_password(
            uuid4(), OLD_PASSWORD, NEW_PASSWORD, USER_AGENT, DEVICE_ID
        )

    assert repository.passwords_stored == []


# --- what the rotation does to real tokens -----------------------------------


def _security(repository: _AuthRepository) -> SecurityService:
    """The real validator, over the same fake the change was applied to."""
    return SecurityService(
        jwt_manager=jwt_manager(),
        uow=cast(AuthUowPort, _Uow(repository)),
    )


@pytest.mark.asyncio
async def test_another_devices_access_token_stops_working_at_once() -> None:
    """The reason the stamp is rotated rather than only the rows revoked.

    Validation matches a token against the stamp and never against a session
    row, so a stolen access token outlives the row it came from. This is the
    only assertion here that cannot be inferred from the fake's bookkeeping.
    """
    user = _user()
    mine = _session(cast('UUID', user.id))
    theirs = _session(cast('UUID', user.id), user_agent=OTHER_AGENT)
    service, repository = _build(user, [mine, theirs])
    security = _security(repository)
    stolen, _ = service.create_access_token(user, 'fingerprint-theirs')

    assert (await security.authenticate(stolen)).id == user.id
    await service.change_password(
        cast('UUID', user.id), OLD_PASSWORD, NEW_PASSWORD, USER_AGENT, DEVICE_ID
    )

    with pytest.raises(AuthUnauthorizedException):
        await security.authenticate(stolen)


@pytest.mark.asyncio
async def test_the_caller_recovers_transparently_by_refreshing() -> None:
    """Their access token dies too; the next refresh mints one that works.

    The refresh row survived the change, and the refresh path never reads the
    stamp, so the new pair is built against the rotated one.
    """
    user = _user()
    mine = _session(cast('UUID', user.id))
    service, repository = _build(user, [mine])
    security = _security(repository)
    before, _ = service.create_access_token(user, 'fingerprint-mine')

    await service.change_password(
        cast('UUID', user.id), OLD_PASSWORD, NEW_PASSWORD, USER_AGENT, DEVICE_ID
    )

    after, _ = service.create_access_token(user, 'fingerprint-mine')
    resolved = await security.authenticate(after)
    assert resolved.id == user.id
    assert after != before
    with pytest.raises(AuthUnauthorizedException):
        await security.authenticate(before)


@pytest.mark.asyncio
async def test_the_callers_own_row_is_survived_by_the_change() -> None:
    """Rotation does not revoke every row: the caller's session must survive."""
    user = _user()
    mine = _session(cast('UUID', user.id))
    theirs = _session(cast('UUID', user.id), user_agent=OTHER_AGENT)
    service, repository = _build(user, [theirs, mine])

    await service.change_password(
        cast('UUID', user.id), OLD_PASSWORD, NEW_PASSWORD, USER_AGENT, DEVICE_ID
    )

    assert repository.revoked_others == [(user.id, mine.id)]
    assert repository.every_token_revoked == []
    assert all(session.revoked_at is None for session in repository.sessions)


@pytest.mark.asyncio
async def test_signing_out_everywhere_still_rotates_and_revokes_every_row() -> None:
    """The sibling of change-password, deliberately doing something else.

    ``change_password`` spares one row; this spares none. They now share the
    rotation, which is exactly why the difference is worth pinning — a later
    reader has every reason to think they are the same call.
    """
    user = _user()
    mine = _session(cast('UUID', user.id))
    theirs = _session(cast('UUID', user.id), user_agent=OTHER_AGENT)
    service, repository = _build(user, [mine, theirs])
    security = _security(repository)
    token, _ = service.create_access_token(user, 'fingerprint-mine')

    await service.revoke_all_sessions(cast('UUID', user.id))

    assert repository.stamps_rotated == [user.id]
    assert repository.every_token_revoked == [user.id]
    assert repository.revoked_others == []
    with pytest.raises(AuthUnauthorizedException):
        await security.authenticate(token)


@pytest.mark.asyncio
async def test_a_change_that_fails_partway_leaves_nothing_behind() -> None:
    """Three pieces of state move together or none of them do.

    The revocation is the step that fails in the field, and by then the password
    and the stamp have already been written inside the same transaction. With a
    real unit of work the rollback takes them back; the fake has to be told to
    do the same, or this test would be asserting nothing.
    """
    user = _user()
    mine = _session(cast('UUID', user.id))
    service, repository = _build(user, [mine])
    stamp_before = user.security_stamp
    repository.refuse_revocations = True

    with pytest.raises(ConnectionError):
        await service.change_password(
            cast('UUID', user.id), OLD_PASSWORD, NEW_PASSWORD, USER_AGENT, DEVICE_ID
        )

    assert repository.stamps_rotated == []
    assert repository.passwords_stored == []
    assert user.security_stamp == stamp_before
    assert PasswordService().verify_password(user.password, OLD_PASSWORD)
