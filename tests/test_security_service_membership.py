"""A valid identity with no seat in the organization is forbidden, not signed out.

A 401 tells a client the session is dead, so it logs the user out; a missing
membership is a different failure and must be told apart from it.
"""

from __future__ import annotations

from uuid import uuid4

import pytest
from support import jwt_manager

from volve_auth.application.security_service import SecurityService
from volve_auth.domain.exceptions import AuthForbiddenException
from volve_auth.domain.models import User
from volve_auth.testing import InMemoryAuthRepository, StubUnitOfWork

STAMP = 'stamp'


async def _security(user: User) -> tuple[SecurityService, User, str]:
    repository = InMemoryAuthRepository()
    stored = await repository.save(user)
    manager = jwt_manager()
    _, expire_at, issued_at = manager.get_expired_times()
    token = manager.create_access_token(
        manager.get_access_payload(stored, 'fingerprint', expire_at, issued_at),
        expire_at,
    )
    service = SecurityService(jwt_manager=manager, uow=StubUnitOfWork(auth=repository))
    return service, stored, token


def _user(**overrides: object) -> User:
    user = User(email='a@b.co', password='x', security_stamp=STAMP)
    for name, value in overrides.items():
        setattr(user, name, value)
    return user


@pytest.mark.asyncio
async def test_a_user_without_membership_gets_a_coded_403() -> None:
    service, _, token = await _security(_user())

    with pytest.raises(AuthForbiddenException) as raised:
        await service.authenticate(token, org_id=uuid4())

    assert raised.value.status_hint == 403
    assert raised.value.details == {'code': 'NOT_ORG_MEMBER'}


@pytest.mark.asyncio
async def test_an_admin_needs_no_membership() -> None:
    service, stored, token = await _security(_user(is_admin=True))

    assert await service.authenticate(token, org_id=uuid4()) is stored


@pytest.mark.asyncio
async def test_without_an_org_context_no_membership_is_required() -> None:
    service, stored, token = await _security(_user())

    assert await service.authenticate(token) is stored
