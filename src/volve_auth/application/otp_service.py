import hashlib
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from volve_auth.application.ports import AuthUnitOfWork, StorageNotReadyError
from volve_auth.domain.exceptions import (
    InvalidOtpException,
    OtpTooFrequentException,
)
from volve_auth.domain.models import ConsumerOtp

#: How long a freshly issued code stays usable.
OTP_LIFETIME = timedelta(minutes=5)
#: How long a phone must wait before it can be issued a new code.
OTP_REISSUE_COOLDOWN = timedelta(seconds=60)
#: Wrong guesses allowed against one code before it is destroyed.
OTP_MAX_ATTEMPTS = 5
#: Length of the code handed to the consumer.
OTP_LENGTH = 6


@dataclass
class ConsumerOtpService:
    """Issues and verifies the one-time passwords consumers log in with.

    The code never reaches the database: only the hex digest of its SHA-256
    hash is stored, and the comparison runs in constant time against that
    digest, so neither a table dump nor a response timing tells an attacker
    which digits are right.

    Each rule below is enforced here rather than in the repository, because
    each one is a decision about whether a *candidate* is acceptable, and the
    repository only moves rows:

    * **Expiry** — a code older than :data:`OTP_LIFETIME` is refused, and the
      row is dropped as soon as it is noticed.
    * **Attempt budget** — every wrong code spends one of
      :data:`OTP_MAX_ATTEMPTS` attempts; the wrong one that would exceed the
      budget destroys the row instead of persisting the count.
    * **Single use** — a successful verification deletes the row in the same
      transaction that accepted it, so a replay finds nothing.
    * **Cooldown** — a phone inside :data:`OTP_REISSUE_COOLDOWN` of its last
      issue is refused, which bounds both SMS spend and guess throughput.
    """

    uow: AuthUnitOfWork

    async def issue(self, phone: str) -> str:
        """Store a fresh code for this phone and return its plaintext.

        The caller owns the plaintext from here on: it has to hand the code
        to whatever delivers it, and must not persist, log or echo it.
        """
        async with self.uow:
            repository = self.uow.consumer_otp
            now = datetime.now(UTC)
            existing = await repository.find_by_phone(phone)

            if existing is not None and now - _as_utc(existing.created_at) < (
                OTP_REISSUE_COOLDOWN
            ):
                raise OtpTooFrequentException(
                    retry_after=_seconds_left(existing.created_at, now)
                )

            code = _generate_code()
            await repository.issue(
                _pending_otp(phone, code, now),
            )

        return code

    async def verify(self, phone: str, candidate: str) -> None:
        """Consume this phone's code if `candidate` matches it.

        Raises :class:`InvalidOtpException` on any refusal and returns
        normally only when the code was correct, unexpired and within its
        attempt budget — in which case it is no longer usable.
        """
        async with self.uow:
            accepted = await self._consume(phone, candidate)

        # Deliberately outside the unit of work. The scope commits on a clean
        # exit and rolls back on an exception, so raising from inside it would
        # discard the very bookkeeping a refusal exists to record: the spent
        # attempt, and the row the expiry and exhaustion paths delete. The
        # refusal is therefore decided inside the transaction and raised after
        # it has committed, which keeps the frozen commit/rollback semantics
        # every other caller depends on and still makes a wrong guess cost
        # the guesser.
        if not accepted:
            raise InvalidOtpException()

    async def purge_expired(self) -> int:
        """Delete every code whose expiry has already passed.

        Run once per process at startup. A code is otherwise removed only
        when its own phone returns to use it or replace it, so numbers that
        are issued a code and never come back would keep that row — and the
        storage behind it — for the life of the deployment.

        A database that has not been migrated yet has no table to sweep, and
        that is not a reason to refuse to boot: the purge reports nothing
        removed and returns, leaving the table to be swept by the next start
        once the migrations have run. A repository reports that case as
        ``StorageNotReadyError``, so that is what is caught here.
        """
        async with self.uow:
            try:
                removed = await self.uow.consumer_otp.purge_expired()
            except StorageNotReadyError:
                removed = 0

        return removed

    async def _consume(self, phone: str, candidate: str) -> bool:
        """Apply one verification attempt inside the open unit of work.

        Returns True only when the candidate was correct, in which case the
        code has already been deleted. Every other outcome returns False after
        recording whatever that outcome owes the next attempt: the spent
        guess, or the removal of a code that is expired or spent out.
        """
        repository = self.uow.consumer_otp
        existing = await repository.find_by_phone(phone)

        if existing is None:
            return False

        now = datetime.now(UTC)

        if now >= _as_utc(existing.expires_at):
            await repository.delete_by_phone(phone)
            return False

        if existing.attempts >= OTP_MAX_ATTEMPTS:
            await repository.delete_by_phone(phone)
            return False

        # Reserve the attempt before comparing, so parallel guesses each spend
        # one and the budget holds even when requests overlap.
        spent = await repository.increment_attempts(phone)
        if spent is not None and spent > OTP_MAX_ATTEMPTS:
            await repository.delete_by_phone(phone)
            return False

        if not _matches(existing.code_hash, candidate):
            if spent is not None and spent >= OTP_MAX_ATTEMPTS:
                await repository.delete_by_phone(phone)
            return False

        await repository.delete_by_phone(phone)
        return True


def _seconds_left(issued_at: datetime, now: datetime) -> int:
    """Whole seconds until the re-issue cooldown on a code issued at `issued_at`."""
    remaining = OTP_REISSUE_COOLDOWN - (now - _as_utc(issued_at))
    return max(1, int(remaining.total_seconds()) + 1)


def _generate_code() -> str:
    return ''.join(secrets.choice('0123456789') for _ in range(OTP_LENGTH))


def _hash(code: str) -> str:
    return hashlib.sha256(code.encode()).hexdigest()


def _matches(stored_hash: str, candidate: str) -> bool:
    return secrets.compare_digest(stored_hash, _hash(candidate))


def _pending_otp(phone: str, code: str, issued_at: datetime) -> ConsumerOtp:
    return ConsumerOtp(
        phone=phone,
        code_hash=_hash(code),
        expires_at=issued_at + OTP_LIFETIME,
        created_at=issued_at,
    )


def _as_utc(moment: datetime) -> datetime:
    """Read a stored timestamp as UTC.

    A ``DateTime(timezone=True)`` column round-trips with an offset, but a
    value handed back by an in-memory double may be naive; comparing that to
    an aware ``now`` would raise instead of expire.
    """
    if moment.tzinfo is None:
        return moment.replace(tzinfo=UTC)
    return moment
