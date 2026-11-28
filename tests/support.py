"""Helpers shared by the service tests."""

from __future__ import annotations

from types import TracebackType
from typing import Self

from volve_auth.application.jwt_manager import JwtConfig, JWTManager
from volve_auth.application.ports import IOauthProvider, IOauthProviderRegistry
from volve_auth.application.repositories import IAuthRepository
from volve_auth.domain.models import ProviderName
from volve_auth.testing import StubUnitOfWork

JWT_CONFIG = JwtConfig(
    secret_key='unit-test-access-secret-0123456789abcdef',
    refresh_secret_key='unit-test-refresh-secret-0123456789abcdef',
    access_token_minutes=30,
    refresh_token_minutes=10080,
)


def jwt_manager() -> JWTManager:
    return JWTManager(JWT_CONFIG)


class FakeRegistry(IOauthProviderRegistry):
    def __init__(self, provider: IOauthProvider) -> None:
        self._providers: dict[ProviderName, IOauthProvider] = {
            provider.provider_name: provider
        }

    def get(self, provider: ProviderName) -> IOauthProvider:
        return self._providers[provider]

    def list_providers(self) -> list[ProviderName]:
        return list(self._providers)


class SessionBoundUnitOfWork(StubUnitOfWork):
    """A unit of work that releases its session when a scope exits.

    A real database unit of work binds a session on ``__aenter__`` and releases
    it on ``__aexit__``. Opening a scope inside another therefore releases the
    session the outer scope still holds, and the outer exit fails; this double
    reproduces that, so code that nests scopes by mistake is caught.
    """

    def __init__(self, *, auth: IAuthRepository | None = None) -> None:
        super().__init__(auth=auth)
        self._open = False

    async def __aenter__(self) -> Self:
        self._open = True
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        if not self._open:
            raise RuntimeError('no open session: the scope was released early')
        self._open = False
        await super().__aexit__(exc_type, exc_val, exc_tb)
