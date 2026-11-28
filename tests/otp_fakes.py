"""In-memory stand-ins for consumer OTP persistence.

The repository double below stores one :class:`ConsumerOtp` per phone in a
dict, which is enough to exercise the service's decisions: what a code looks
like, when a phone may ask again, which refusal each candidate earns, and how
the attempt budget is spent.

It is deliberately **not** enough to exercise how those decisions are made
durable. There is no ``UNIQUE(phone)`` behind this dict, so a re-issue can
never collide, and the unit of work it is handed counts its boundaries without
changing the stored rows — a rollback here undoes nothing, so a refusal raised
from inside the scope leaves the increment and the delete exactly where they
were. Both of those behaviours passed against this double and only failed
against a real database, so every test that depends on either one lives in
``tests/integration/modules/auth/test_consumer_otp.py`` instead.

What this double *can* prove that the database cannot is ordering: it records
which methods the service called and in what order, so "the cooldown refused
before the repository was asked to write" is observable here and nowhere else.
"""

from __future__ import annotations

from volve_auth.application.ports import IConsumerOtpRepository, StorageNotReadyError
from volve_auth.domain.models import ConsumerOtp


def missing_relation_error() -> StorageNotReadyError:
    """What the repository raises when the OTP table has not been created yet."""
    return StorageNotReadyError('relation "consumer_otp" does not exist')


class FakeConsumerOtpRepository(IConsumerOtpRepository):
    """One live code per phone, kept in a dict.

    ``issued`` counts the writes the service asked for, and ``calls`` records
    every method it called, so a test can tell "refused before writing" from
    "refused after writing and then undid it".
    """

    def __init__(self) -> None:
        self.rows: dict[str, ConsumerOtp] = {}
        self.calls: list[str] = []
        self.issued = 0
        self.purge_raises: Exception | None = None
        self.purge_result = 0

    async def find_by_phone(self, phone: str) -> ConsumerOtp | None:
        self.calls.append('find_by_phone')
        return self.rows.get(phone)

    async def issue(self, otp: ConsumerOtp) -> ConsumerOtp:
        self.calls.append('issue')
        self.issued += 1
        self.rows[otp.phone] = otp
        return otp

    async def increment_attempts(self, phone: str) -> int | None:
        self.calls.append('increment_attempts')
        row = self.rows.get(phone)
        if row is None:
            return None
        row.attempts += 1
        return row.attempts

    async def delete_by_phone(self, phone: str) -> bool:
        self.calls.append('delete_by_phone')
        return self.rows.pop(phone, None) is not None

    async def purge_expired(self) -> int:
        self.calls.append('purge_expired')
        if self.purge_raises is not None:
            raise self.purge_raises
        return self.purge_result
