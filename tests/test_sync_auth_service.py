"""The blocking facade: same results as the async service, one loop for all calls."""

from __future__ import annotations

import asyncio
import threading
from unittest.mock import AsyncMock
from uuid import uuid4

from volve_auth.application.request_context import RequestContext
from volve_auth.application.service import AuthService
from volve_auth.application.sync import SyncAuthService, SyncBridge
from volve_auth.domain.models import User

TOKENS = {
    'access_token': 'a',
    'refresh_token': 'r',
    'token_type': 'bearer',
    'expire_in': 1,
    'refresh_expire_in': 2,
}


def test_the_bridge_runs_every_call_on_one_loop_off_the_caller_thread() -> None:
    async def where() -> tuple[int, int]:
        return id(asyncio.get_running_loop()), threading.get_ident()

    with SyncBridge() as bridge:
        first, second = bridge.run(where()), bridge.run(where())

    assert first[0] == second[0]
    assert first[1] != threading.get_ident()


def test_a_sync_call_returns_what_the_async_service_returns() -> None:
    service = AsyncMock(spec=AuthService)
    service.refresh.return_value = TOKENS
    context = RequestContext(user_agent='agent')

    with SyncBridge() as bridge:
        facade = SyncAuthService(service, bridge)
        tokens = facade.refresh('tok', context)

    assert tokens == TOKENS
    service.refresh.assert_awaited_once_with('tok', context)


def test_an_async_failure_surfaces_to_the_blocking_caller() -> None:
    service = AsyncMock(spec=AuthService)
    service.register.side_effect = ValueError('taken')

    with SyncBridge() as bridge:
        facade = SyncAuthService(service, bridge)
        try:
            facade.register('a@b.co', 'pw')
        except ValueError as error:
            assert str(error) == 'taken'
        else:
            raise AssertionError('expected the service error to propagate')


def test_register_and_session_calls_pass_their_arguments_through() -> None:
    service = AsyncMock(spec=AuthService)
    user = User(email='a@b.co', password='x')
    service.register.return_value = user
    user_id = uuid4()

    with SyncBridge() as bridge:
        facade = SyncAuthService(service, bridge)
        assert facade.register('a@b.co', 'pw', 'Ann') is user
        facade.revoke_all_sessions(user_id)

    service.register.assert_awaited_once_with('a@b.co', 'pw', 'Ann')
    service.revoke_all_sessions.assert_awaited_once_with(user_id)
