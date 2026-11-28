"""The consumer OTP service, exercised through in-memory doubles.

These tests cover what the service *decides* — the shape of a code, the
cooldown boundary, what each refusal costs, and the missing-table tolerance of
the startup sweep. Everything that depends on a transaction being committed or
rolled back is deliberately absent; see the caveat in
``tests/unit/shared/uow_fakes.py`` for why, and
``tests/integration/modules/auth/test_consumer_otp.py`` for those.
"""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta

import pytest
from otp_fakes import (
    FakeConsumerOtpRepository,
    missing_relation_error,
)

from volve_auth.application.otp_service import (
    OTP_LENGTH,
    OTP_REISSUE_COOLDOWN,
    ConsumerOtpService,
)
from volve_auth.domain.exceptions import (
    InvalidOtpException,
    OtpTooFrequentException,
)
from volve_auth.testing import StubUnitOfWork

PHONE = '+32400000001'
WRONG_CODE = '000000'


class UnrelatedDatabaseFailure(RuntimeError):
    """A failure the purge is not meant to absorb."""


def _digest(code: str) -> str:
    return hashlib.sha256(code.encode()).hexdigest()


def _past_the_cooldown() -> datetime:
    return datetime.now(UTC) - OTP_REISSUE_COOLDOWN - timedelta(seconds=1)


@pytest.fixture
def repository() -> FakeConsumerOtpRepository:
    return FakeConsumerOtpRepository()


@pytest.fixture
def uow(repository: FakeConsumerOtpRepository) -> StubUnitOfWork:
    return StubUnitOfWork(consumer_otp=repository)


@pytest.fixture
def service(uow: StubUnitOfWork) -> ConsumerOtpService:
    return ConsumerOtpService(uow=uow)


async def test_issue_returns_six_digits_and_stores_only_the_digest(
    service: ConsumerOtpService,
    repository: FakeConsumerOtpRepository,
) -> None:
    """The plaintext goes back to the caller; the store keeps sha256 of it.

    The digest comparison is a boolean: a failing message that quoted either
    side would put a replayable code, or an offline-crackable digest, into the
    test log.
    """
    code = await service.issue(PHONE)

    assert len(code) == OTP_LENGTH
    assert code.isdigit()

    row = repository.rows[PHONE]
    assert (row.code_hash == hashlib.sha256(code.encode()).hexdigest()) is True, (
        'the stored code_hash is not the sha256 digest of the issued code'
    )
    assert (row.code_hash != code) is True, 'the stored code_hash is the plaintext'


async def test_each_issue_mints_an_independent_code(
    service: ConsumerOtpService,
    repository: FakeConsumerOtpRepository,
) -> None:
    """Two phones never share a code, and neither row leaks into the other."""
    first = await service.issue(PHONE)
    second = await service.issue('+32400000002')

    assert first != second
    assert set(repository.rows) == {PHONE, '+32400000002'}
    assert repository.rows[PHONE].phone == PHONE


async def test_a_phone_inside_the_cooldown_is_refused_before_any_write(
    service: ConsumerOtpService,
    repository: FakeConsumerOtpRepository,
    uow: StubUnitOfWork,
) -> None:
    """The second request inside the cooldown never reaches the repository.

    Ordering is the assertion, not just the exception: a cooldown that issued
    first and raised afterwards would hand the consumer a code they were never
    told about, would spend an SMS, and would reset the attempt budget of a
    code still live. The database cannot see this — a refused issue rolls the
    whole test transaction back — so the write count is the only place it is
    observable.
    """
    code = await service.issue(PHONE)

    writes_before = repository.issued

    with pytest.raises(OtpTooFrequentException):
        await service.issue(PHONE)

    assert repository.issued == writes_before
    assert repository.rows[PHONE].code_hash == hashlib.sha256(code.encode()).hexdigest()


async def test_the_cooldown_boundary_is_sixty_seconds(
    service: ConsumerOtpService,
    repository: FakeConsumerOtpRepository,
) -> None:
    """One second short of the cooldown is still refused; past it is allowed.

    The row's ``created_at`` is backdated rather than slept through, so the
    boundary is pinned on both sides without a test that takes a minute.
    """
    first_code = await service.issue(PHONE)
    row = repository.rows[PHONE]

    row.created_at = datetime.now(UTC) - OTP_REISSUE_COOLDOWN + timedelta(seconds=1)
    with pytest.raises(OtpTooFrequentException):
        await service.issue(PHONE)

    row.created_at = _past_the_cooldown()
    second_code = await service.issue(PHONE)

    assert second_code != first_code
    assert repository.rows[PHONE].code_hash == _digest(second_code)


async def test_a_reissued_code_starts_from_a_fresh_attempt_budget(
    service: ConsumerOtpService,
    repository: FakeConsumerOtpRepository,
) -> None:
    """A new code replaces the old one's whole issuance, budget included.

    Without the reset the consumer would arrive to a phone whose first five
    guesses are already spent by guesses against a code they never received.
    """
    await service.issue(PHONE)
    for _ in range(3):
        with pytest.raises(InvalidOtpException):
            await service.verify(PHONE, WRONG_CODE)

    assert repository.rows[PHONE].attempts == 3

    repository.rows[PHONE].created_at = _past_the_cooldown()
    await service.issue(PHONE)

    assert repository.rows[PHONE].attempts == 0


async def test_wrong_guesses_spend_the_budget_one_at_a_time(
    service: ConsumerOtpService,
    repository: FakeConsumerOtpRepository,
) -> None:
    """Each refusal costs exactly one attempt, and the count is observable."""
    await service.issue(PHONE)

    for expected in range(1, 5):
        with pytest.raises(InvalidOtpException):
            await service.verify(PHONE, WRONG_CODE)
        assert repository.rows[PHONE].attempts == expected


async def test_the_fifth_wrong_guess_destroys_the_code(
    service: ConsumerOtpService,
    repository: FakeConsumerOtpRepository,
) -> None:
    """The guess that would exceed the budget removes the row it overspends."""
    code = await service.issue(PHONE)

    for _ in range(5):
        with pytest.raises(InvalidOtpException):
            await service.verify(PHONE, WRONG_CODE)

    assert PHONE not in repository.rows

    with pytest.raises(InvalidOtpException):
        await service.verify(PHONE, code)


async def test_a_correct_code_is_accepted_and_then_spent(
    service: ConsumerOtpService,
    repository: FakeConsumerOtpRepository,
) -> None:
    """Success returns normally, deletes the row, and cannot be replayed."""
    code = await service.issue(PHONE)

    await service.verify(PHONE, code)

    assert PHONE not in repository.rows

    with pytest.raises(InvalidOtpException):
        await service.verify(PHONE, code)


async def test_an_expired_code_is_refused_and_removed(
    service: ConsumerOtpService,
    repository: FakeConsumerOtpRepository,
) -> None:
    """Past its expiry a code is not merely refused: its row is dropped."""
    code = await service.issue(PHONE)
    repository.rows[PHONE].expires_at = datetime.now(UTC) - timedelta(seconds=1)

    with pytest.raises(InvalidOtpException):
        await service.verify(PHONE, code)

    assert PHONE not in repository.rows


async def test_every_refusal_looks_the_same_from_outside(
    service: ConsumerOtpService,
    repository: FakeConsumerOtpRepository,
) -> None:
    """Unknown phone, wrong code and expired code raise one exception.

    Distinct exceptions, or distinct messages, would tell a guesser whether
    the number is registered and whether they are close.
    """
    with pytest.raises(InvalidOtpException) as never_issued:
        await service.verify(PHONE, WRONG_CODE)

    code = await service.issue(PHONE)
    with pytest.raises(InvalidOtpException) as wrong:
        await service.verify(PHONE, WRONG_CODE)

    repository.rows[PHONE].expires_at = datetime.now(UTC) - timedelta(seconds=1)
    with pytest.raises(InvalidOtpException) as expired:
        await service.verify(PHONE, code)

    assert type(never_issued.value) is type(wrong.value) is type(expired.value)
    assert never_issued.value.message == wrong.value.message == expired.value.message


async def test_a_successful_verification_leaves_the_transaction_committed(
    service: ConsumerOtpService,
    uow: StubUnitOfWork,
) -> None:
    """The delete a success performs has to be durable, so the scope commits.

    This is the boundary that cannot be proven with this fake — the row is
    gone from the dict whether or not ``commit`` was called — but the counter
    still pins that the service exits cleanly rather than unwinding, which is
    what decides the fate of the delete.
    """
    code = await service.issue(PHONE)
    await service.verify(PHONE, code)

    assert uow.commits == 2
    assert uow.rollbacks == 0


async def test_a_refused_verification_commits_before_it_raises(
    service: ConsumerOtpService,
    uow: StubUnitOfWork,
) -> None:
    """A refusal raises *after* the scope closed, not from inside it.

    Raising from inside would roll back the very bookkeeping the refusal
    exists to record: the spent attempt, and the delete that follows an expiry
    or an exhausted budget. So the scope must exit cleanly — one commit, no
    rollback — and the exception is raised outside it.
    """
    await service.issue(PHONE)

    with pytest.raises(InvalidOtpException):
        await service.verify(PHONE, WRONG_CODE)

    assert uow.rollbacks == 0
    assert uow.commits == 2


async def test_purge_reports_nothing_removed_when_the_table_does_not_exist(
    service: ConsumerOtpService,
    repository: FakeConsumerOtpRepository,
    uow: StubUnitOfWork,
) -> None:
    """An unmigrated database must not stop the process from booting.

    The sweep runs in the lifespan, so raising here would take the whole
    application down on a database that is merely one migration behind. It
    returns 0 instead and leaves the table to be swept after the migration.
    """
    repository.purge_raises = missing_relation_error()

    assert await service.purge_expired() == 0
    assert 'purge_expired' in repository.calls
    assert uow.commits == 1
    assert uow.rollbacks == 0


async def test_a_purge_propagates_failures_it_does_not_recognise(
    service: ConsumerOtpService,
    repository: FakeConsumerOtpRepository,
) -> None:
    """Only a store that is not ready is tolerated; a real database error still raises.

    Swallowing every database error would turn a permissions problem into
    a silent "nothing to sweep", and the operator would never learn about it.
    """
    repository.purge_raises = UnrelatedDatabaseFailure()

    with pytest.raises(UnrelatedDatabaseFailure):
        await service.purge_expired()
