"""Reusable test support for implementations of the auth ports.

* ``*Contract`` classes: behavior every repository backend must show. Subclass
  one in your own test module, prefix the subclass with ``Test`` and provide the
  fixtures it names; the package never imports pytest.
* In-memory repositories, :class:`StubUnitOfWork`, :class:`RecordingEmailProvider`
  and :class:`StaticOauthProvider`: typed doubles for testing code built on the
  services without a database.
"""

from volve_auth.testing.contracts import (
    AccountRepositoryContract,
    EmailOtpRepositoryContract,
    ExchangeCodeRepositoryContract,
    SessionRepositoryContract,
    UserRepositoryContract,
)
from volve_auth.testing.memory_auth import InMemoryAuthRepository
from volve_auth.testing.memory_otp import (
    InMemoryConsumerOtpRepository,
    InMemoryEmailOtpRepository,
    InMemoryExchangeCodeRepository,
    InMemoryPasswordResetRepository,
)
from volve_auth.testing.stubs import (
    RecordingEmailProvider,
    StaticOauthProvider,
    StubScope,
    StubUnitOfWork,
)

__all__ = [
    'AccountRepositoryContract',
    'EmailOtpRepositoryContract',
    'ExchangeCodeRepositoryContract',
    'InMemoryAuthRepository',
    'InMemoryConsumerOtpRepository',
    'InMemoryEmailOtpRepository',
    'InMemoryExchangeCodeRepository',
    'InMemoryPasswordResetRepository',
    'RecordingEmailProvider',
    'SessionRepositoryContract',
    'StaticOauthProvider',
    'StubScope',
    'StubUnitOfWork',
    'UserRepositoryContract',
]
