from dataclasses import replace
from datetime import UTC, datetime
from typing import Generic, Protocol, TypeVar

from volve_auth.application.ports import (
    IConsumerOtpRepository,
    IEmailOtpRepository,
    IExchangeCodeRepository,
    IPasswordResetRepository,
)
from volve_auth.domain.models import ConsumerOtp, EmailOtp, ExchangeCode


class _CodeRow(Protocol):
    attempts: int
    expires_at: datetime


RowT = TypeVar('RowT', bound=_CodeRow)


class _KeyedCodes(Generic[RowT]):
    """One live row per key, the invariant every OTP table enforces."""

    def __init__(self) -> None:
        self.rows: dict[str, RowT] = {}

    def _find(self, key: str) -> RowT | None:
        return self.rows.get(key)

    def _put(self, key: str, row: RowT) -> RowT:
        self.rows[key] = row
        return row

    def _increment(self, key: str) -> int | None:
        row = self.rows.get(key)
        if row is None:
            return None
        row.attempts += 1
        return row.attempts

    def _remove(self, key: str) -> bool:
        return self.rows.pop(key, None) is not None

    async def purge_expired(self) -> int:
        now = datetime.now(UTC)
        expired = [key for key, row in self.rows.items() if row.expires_at < now]
        for key in expired:
            del self.rows[key]
        return len(expired)


class InMemoryConsumerOtpRepository(_KeyedCodes[ConsumerOtp], IConsumerOtpRepository):
    async def find_by_phone(self, phone: str) -> ConsumerOtp | None:
        return self._find(phone)

    async def issue(self, otp: ConsumerOtp) -> ConsumerOtp:
        return self._put(otp.phone, replace(otp, id=otp.id or len(self.rows) + 1))

    async def increment_attempts(self, phone: str) -> int | None:
        return self._increment(phone)

    async def delete_by_phone(self, phone: str) -> bool:
        return self._remove(phone)


class _InMemoryEmailCodes(_KeyedCodes[EmailOtp]):
    async def find_by_email(self, email: str) -> EmailOtp | None:
        return self._find(email)

    async def find_by_link_token_hash(self, token_hash: str) -> EmailOtp | None:
        return next(
            (r for r in self.rows.values() if r.link_token_hash == token_hash), None
        )

    async def issue(self, otp: EmailOtp) -> EmailOtp:
        return self._put(otp.email, replace(otp, id=otp.id or len(self.rows) + 1))

    async def increment_attempts(self, email: str) -> int | None:
        return self._increment(email)

    async def delete_by_email(self, email: str) -> bool:
        return self._remove(email)


class InMemoryEmailOtpRepository(_InMemoryEmailCodes, IEmailOtpRepository):
    pass


class InMemoryPasswordResetRepository(_InMemoryEmailCodes, IPasswordResetRepository):
    pass


class InMemoryExchangeCodeRepository(IExchangeCodeRepository):
    def __init__(self) -> None:
        self.rows: dict[str, ExchangeCode] = {}

    async def issue(self, code: ExchangeCode) -> None:
        self.rows[code.code_hash] = code

    async def consume(self, code_hash: str) -> ExchangeCode | None:
        return self.rows.pop(code_hash, None)

    async def purge_expired(self) -> int:
        now = datetime.now(UTC)
        expired = [key for key, row in self.rows.items() if row.expires_at < now]
        for key in expired:
            del self.rows[key]
        return len(expired)
