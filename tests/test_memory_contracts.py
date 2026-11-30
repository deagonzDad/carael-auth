"""The in-memory doubles obey the same contracts as a real backend."""

from __future__ import annotations

from uuid import UUID

import pytest

from volve_auth.domain.models import User
from volve_auth.testing import (
    AccountRepositoryContract,
    EmailOtpRepositoryContract,
    ExchangeCodeRepositoryContract,
    InMemoryAuthRepository,
    InMemoryEmailOtpRepository,
    InMemoryExchangeCodeRepository,
    SessionRepositoryContract,
    UserRepositoryContract,
)


@pytest.fixture
async def memory_auth() -> InMemoryAuthRepository:
    return InMemoryAuthRepository()


@pytest.fixture
async def user_id(memory_auth: InMemoryAuthRepository) -> UUID:
    saved = await memory_auth.save(User(email='u@example.test', password='x'))
    assert saved.id is not None
    return saved.id


@pytest.fixture
def sessions(memory_auth: InMemoryAuthRepository) -> InMemoryAuthRepository:
    return memory_auth


@pytest.fixture
def accounts(memory_auth: InMemoryAuthRepository) -> InMemoryAuthRepository:
    return memory_auth


@pytest.fixture
def email_otps() -> InMemoryEmailOtpRepository:
    return InMemoryEmailOtpRepository()


@pytest.fixture
def exchange_codes() -> InMemoryExchangeCodeRepository:
    return InMemoryExchangeCodeRepository()


@pytest.fixture
def users(memory_auth: InMemoryAuthRepository) -> InMemoryAuthRepository:
    return memory_auth


class TestMemorySessions(SessionRepositoryContract):
    pass


class TestMemoryUsers(UserRepositoryContract):
    pass


class TestMemoryAccounts(AccountRepositoryContract):
    pass


class TestMemoryEmailOtps(EmailOtpRepositoryContract):
    pass


class TestMemoryExchangeCodes(ExchangeCodeRepositoryContract):
    pass
