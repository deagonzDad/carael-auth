from types import TracebackType
from typing import Self

from volve_auth.application.oauth_identity import OAuthIdentity
from volve_auth.application.ports import (
    IConsumerOtpRepository,
    IEmailOtpRepository,
    IEmailProvider,
    IExchangeCodeRepository,
    IOauthProvider,
    IPasswordResetRepository,
)
from volve_auth.application.repositories import IAuthRepository
from volve_auth.domain.models import ProviderName
from volve_auth.testing.memory_auth import InMemoryAuthRepository
from volve_auth.testing.memory_otp import (
    InMemoryConsumerOtpRepository,
    InMemoryEmailOtpRepository,
    InMemoryExchangeCodeRepository,
    InMemoryPasswordResetRepository,
)


class StubScope:
    """Opens and closes like a unit of work and counts its boundary.

    ``commit`` and ``rollback`` move a counter and nothing else, so a rollback
    undoes no write: durability belongs to a database-backed test. ``calls`` is
    an optional log shared with other doubles to assert ordering.
    """

    def __init__(self, calls: list[str] | None = None) -> None:
        self.commits = 0
        self.rollbacks = 0
        self.calls = calls

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        if exc_type is None:
            await self.commit()
        else:
            await self.rollback()

    async def commit(self) -> None:
        self.commits += 1
        if self.calls is not None:
            self.calls.append('uow:commit')

    async def rollback(self) -> None:
        self.rollbacks += 1
        if self.calls is not None:
            self.calls.append('uow:rollback')


class StubUnitOfWork(StubScope):
    """An ``AuthUnitOfWork`` backed by the in-memory repositories.

    Pass any port implementation (an ``AsyncMock(spec=...)`` for call
    assertions, or your own) to replace one of them.
    """

    def __init__(
        self,
        *,
        auth: IAuthRepository | None = None,
        consumer_otp: IConsumerOtpRepository | None = None,
        email_otp: IEmailOtpRepository | None = None,
        password_reset: IPasswordResetRepository | None = None,
        exchange_code: IExchangeCodeRepository | None = None,
        calls: list[str] | None = None,
    ) -> None:
        super().__init__(calls)
        self.auth = auth or InMemoryAuthRepository()
        self.consumer_otp = consumer_otp or InMemoryConsumerOtpRepository()
        self.email_otp = email_otp or InMemoryEmailOtpRepository()
        self.password_reset = password_reset or InMemoryPasswordResetRepository()
        self.exchange_code = exchange_code or InMemoryExchangeCodeRepository()


class RecordingEmailProvider(IEmailProvider):
    """Keeps every message instead of sending it."""

    def __init__(self) -> None:
        self.sent: list[tuple[str, str, str]] = []

    async def send_email(self, recipient: str, subject: str, body: str) -> None:
        self.sent.append((recipient, subject, body))


class StaticOauthProvider(IOauthProvider):
    """A provider that vouches for one fixed identity and redeems one code."""

    def __init__(
        self,
        identity: OAuthIdentity,
        *,
        provider_name: ProviderName = 'stub',
        code: str = 'auth-code',
    ) -> None:
        self.provider_name = provider_name
        self.identity = identity
        self.code = code

    def begin(self, state: str) -> str:
        return f'https://idp.example/consent?state={state}'

    async def complete(self, code: str) -> OAuthIdentity:
        if code != self.code:
            raise ValueError('Invalid authorization code')
        return self.identity
