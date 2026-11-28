"""The decisions ``PasswordResetService`` makes, against in-memory doubles.

What these cannot show is durability: the double's unit of work counts its
boundaries without undoing rows, so the attempt budget surviving a refusal and
the one-live-row-per-address upsert belong to a database-backed test.
"""

import re
from datetime import UTC, datetime, timedelta
from typing import cast
from uuid import UUID, uuid4

import pytest

from volve_auth.application.password_reset_service import PasswordResetService
from volve_auth.application.ports import AuthUnitOfWork as AuthUowPort
from volve_auth.application.ports import IEmailProvider
from volve_auth.domain.exceptions import InvalidOtpException
from volve_auth.domain.models import EmailOtp, User
from volve_auth.internal.password_hasher import PasswordService
from volve_auth.testing import StubScope

EMAIL = 'owner@example.com'
NEW_PASSWORD = 'a-brand-new-secret'


class _ResetRepository:
    def __init__(self) -> None:
        self.rows: dict[str, EmailOtp] = {}

    async def find_by_email(self, email: str) -> EmailOtp | None:
        return self.rows.get(email)

    async def find_by_link_token_hash(self, token_hash: str) -> EmailOtp | None:
        return next(
            (r for r in self.rows.values() if r.link_token_hash == token_hash), None
        )

    async def issue(self, otp: EmailOtp) -> EmailOtp:
        self.rows[otp.email] = otp
        return otp

    async def increment_attempts(self, email: str) -> int | None:
        row = self.rows.get(email)
        if row is None:
            return None
        row.attempts += 1
        return row.attempts

    async def delete_by_email(self, email: str) -> bool:
        return self.rows.pop(email, None) is not None


class _AuthRepository:
    def __init__(self, user: User | None) -> None:
        self.user = user
        self.password: str | None = None
        self.changed_at: datetime | None = None
        self.stamp_rotated = False
        self.tokens_revoked = False

    async def find_by_email(self, email: str) -> User | None:
        return self.user if self.user and self.user.email == email else None

    async def update_password(
        self,
        user_id: UUID,
        hashed_password: str,
        changed_at: datetime | None = None,
    ) -> None:
        self.password = hashed_password
        self.changed_at = changed_at

    async def rotate_security_stamp(self, user_id: UUID) -> None:
        self.stamp_rotated = True

    async def revoke_all_user_tokens(self, user_id: UUID) -> None:
        self.tokens_revoked = True


class _Mailbox(IEmailProvider):
    def __init__(self) -> None:
        self.sent: list[dict[str, str]] = []

    async def send_email(self, recipient: str, subject: str, body: str) -> None:
        self.sent.append({'recipient': recipient, 'subject': subject, 'body': body})


class _Uow(StubScope):
    def __init__(self, auth: _AuthRepository, reset: _ResetRepository) -> None:
        super().__init__()
        self.auth = auth
        self.password_reset = reset


def _user(*, active: bool = True) -> User:
    return User(email=EMAIL, password='old-hash', id=uuid4(), is_active=active)


def _build(user: User | None = None):
    auth = _AuthRepository(user)
    reset = _ResetRepository()
    mailbox = _Mailbox()
    service = PasswordResetService(
        uow=cast(AuthUowPort, _Uow(auth, reset)),
        email_provider=mailbox,
        password_service=PasswordService(),
        reset_url='https://app.example.com/reset-password',
    )
    return service, auth, reset, mailbox


def _find(pattern: str, mailbox: _Mailbox) -> str:
    match = re.search(pattern, mailbox.sent[-1]['body'])
    assert match is not None
    return match.group(1)


def _code(mailbox: _Mailbox) -> str:
    return _find(r'>(\d{6})<', mailbox)


def _token(mailbox: _Mailbox) -> str:
    return _find(r'token=([\w-]+)', mailbox)


@pytest.mark.asyncio
async def test_an_unknown_address_is_answered_silently() -> None:
    service, _, reset, mailbox = _build(user=None)

    await service.request('nobody@example.com')

    assert mailbox.sent == []
    assert reset.rows == {}


@pytest.mark.asyncio
async def test_a_disabled_account_is_answered_silently() -> None:
    service, _, _, mailbox = _build(_user(active=False))

    await service.request(EMAIL)

    assert mailbox.sent == []


@pytest.mark.asyncio
async def test_a_known_address_is_mailed_a_code_and_a_link() -> None:
    service, _, reset, mailbox = _build(_user())

    await service.request(EMAIL)

    assert mailbox.sent[0]['recipient'] == EMAIL
    assert len(_code(mailbox)) == 6
    assert 'https://app.example.com/reset-password?token=' in mailbox.sent[0]['body']
    assert EMAIL in reset.rows


@pytest.mark.asyncio
async def test_a_second_request_inside_the_cooldown_sends_nothing() -> None:
    service, _, _, mailbox = _build(_user())

    await service.request(EMAIL)
    await service.request(EMAIL)

    assert len(mailbox.sent) == 1


@pytest.mark.asyncio
async def test_the_right_code_stores_the_password_and_ends_every_session() -> None:
    service, auth, reset, mailbox = _build(_user())
    await service.request(EMAIL)

    await service.reset(EMAIL, _code(mailbox), NEW_PASSWORD)

    assert auth.password is not None and auth.password != NEW_PASSWORD
    assert PasswordService().verify_password(auth.password, NEW_PASSWORD)
    # A reset changes the password, so it stamps the change: the security
    # overview reports it, and an account that never changed one has none.
    assert isinstance(auth.changed_at, datetime)
    assert auth.changed_at.tzinfo is not None
    assert auth.stamp_rotated and auth.tokens_revoked
    assert reset.rows == {}


@pytest.mark.asyncio
async def test_a_wrong_code_is_refused_and_spends_an_attempt() -> None:
    service, auth, reset, mailbox = _build(_user())
    await service.request(EMAIL)
    wrong = '000000' if _code(mailbox) != '000000' else '111111'

    with pytest.raises(InvalidOtpException):
        await service.reset(EMAIL, wrong, NEW_PASSWORD)

    assert auth.password is None
    assert reset.rows[EMAIL].attempts == 1


@pytest.mark.asyncio
async def test_a_code_cannot_be_used_twice() -> None:
    service, _, _, mailbox = _build(_user())
    await service.request(EMAIL)
    code = _code(mailbox)
    await service.reset(EMAIL, code, NEW_PASSWORD)

    with pytest.raises(InvalidOtpException):
        await service.reset(EMAIL, code, NEW_PASSWORD)


@pytest.mark.asyncio
async def test_an_expired_code_is_refused_and_swept() -> None:
    service, auth, reset, mailbox = _build(_user())
    await service.request(EMAIL)
    reset.rows[EMAIL].expires_at = datetime.now(UTC) - timedelta(seconds=1)

    with pytest.raises(InvalidOtpException):
        await service.reset(EMAIL, _code(mailbox), NEW_PASSWORD)

    assert auth.password is None
    assert reset.rows == {}


@pytest.mark.asyncio
async def test_the_mailed_link_token_resets_the_password() -> None:
    service, auth, reset, mailbox = _build(_user())
    await service.request(EMAIL)

    await service.reset_with_link(_token(mailbox), NEW_PASSWORD)

    assert auth.password is not None
    assert auth.stamp_rotated and auth.tokens_revoked
    assert reset.rows == {}


@pytest.mark.asyncio
async def test_an_unknown_link_token_is_refused() -> None:
    service, auth, _, _ = _build(_user())

    with pytest.raises(InvalidOtpException):
        await service.reset_with_link('x' * 43, NEW_PASSWORD)

    assert auth.password is None


def test_the_request_needs_exactly_one_proof() -> None:
    from pydantic import ValidationError

    from volve_auth.application.dtos import ResetPasswordRequest

    ResetPasswordRequest(new_password=NEW_PASSWORD, email=EMAIL, code='123456')
    ResetPasswordRequest(new_password=NEW_PASSWORD, token='t' * 30)
    for bad in (
        {'email': EMAIL},
        {'code': '123456'},
        {'email': EMAIL, 'code': '123456', 'token': 't' * 30},
        {},
    ):
        with pytest.raises(ValidationError):
            ResetPasswordRequest(new_password=NEW_PASSWORD, **bad)
