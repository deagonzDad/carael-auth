import asyncio
import threading
from collections.abc import Coroutine
from dataclasses import dataclass, field
from typing import Self, TypeVar
from uuid import UUID

from volve_auth.application.dtos import UserLoginRequest
from volve_auth.application.ports import TokenData
from volve_auth.application.request_context import RequestContext
from volve_auth.application.service import AuthService
from volve_auth.domain.models import DeviceSession, ProviderName, User

T = TypeVar('T')


class SyncBridge:
    """Runs coroutines to completion from synchronous code.

    One event loop lives on a background thread for the life of the bridge, so
    async resources such as pooled database connections stay bound to a single
    loop across calls, which a fresh ``asyncio.run`` per call would break.
    """

    def __init__(self) -> None:
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(
            target=self._loop.run_forever, name='auth-sync', daemon=True
        )
        self._thread.start()

    def run(self, coroutine: Coroutine[object, object, T]) -> T:
        return asyncio.run_coroutine_threadsafe(coroutine, self._loop).result()

    def close(self) -> None:
        self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join()
        self._loop.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


@dataclass
class SyncAuthService:
    """Blocking facade over :class:`AuthService` for synchronous frameworks."""

    service: AuthService
    bridge: SyncBridge = field(default_factory=SyncBridge)

    def register(
        self, email: str, plain_password: str, full_name: str | None = None
    ) -> User:
        return self.bridge.run(self.service.register(email, plain_password, full_name))

    def login(self, user_login: UserLoginRequest, context: RequestContext) -> TokenData:
        return self.bridge.run(self.service.login(user_login, context))

    def refresh(self, refresh_token: str, context: RequestContext) -> TokenData:
        return self.bridge.run(self.service.refresh(refresh_token, context))

    def logout(self, refresh_token: str) -> None:
        self.bridge.run(self.service.logout(refresh_token))

    def start_session(self, user: User, context: RequestContext) -> TokenData:
        return self.bridge.run(self.service.start_session(user, context))

    def revoke_all_sessions(self, user_id: UUID) -> None:
        self.bridge.run(self.service.revoke_all_sessions(user_id))

    def list_active_sessions(self, user_id: UUID) -> list[DeviceSession]:
        return self.bridge.run(self.service.list_active_sessions(user_id))

    def revoke_device_session(self, user_id: UUID, session_id: UUID) -> bool:
        return self.bridge.run(self.service.revoke_device_session(user_id, session_id))

    def oauth_callback(
        self, provider: ProviderName, code: str, context: RequestContext
    ) -> TokenData:
        return self.bridge.run(self.service.oauth_callback(provider, code, context))

    def oauth_native_callback(
        self, provider: ProviderName, code: str, code_challenge: str
    ) -> str:
        return self.bridge.run(
            self.service.oauth_native_callback(provider, code, code_challenge)
        )

    def exchange_native_code(
        self, code: str, code_verifier: str, context: RequestContext
    ) -> TokenData:
        return self.bridge.run(
            self.service.exchange_native_code(code, code_verifier, context)
        )
