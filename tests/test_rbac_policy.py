"""Pure RBAC checks: ``resource:action`` strings, open resources, admin bypass."""

from __future__ import annotations

from dataclasses import dataclass, field

import pytest

from volve_auth.rbac.models import Action, Permission, Resource
from volve_auth.rbac.policy import (
    has_permission,
    parse_permission,
    permission_spec,
)


@dataclass
class _Principal:
    is_admin: bool = False
    active_permissions: list[Permission] = field(default_factory=list)


def _grant(resource: str, action: Action) -> Permission:
    return Permission(resource=resource, action=action)


def test_a_built_in_resource_equals_its_plain_string() -> None:
    assert Resource.CATALOG == 'catalog'
    assert permission_spec(Resource.CATALOG, Action.READ) == 'catalog:read'


def test_a_grant_on_a_custom_resource_is_honoured() -> None:
    principal = _Principal(active_permissions=[_grant('billing', Action.READ)])

    assert has_permission(principal, 'billing:read') is True
    assert has_permission(principal, 'billing:update') is False
    assert has_permission(principal, 'catalog:read') is False


def test_manage_covers_every_action_on_its_resource_only() -> None:
    principal = _Principal(active_permissions=[_grant(Resource.CATALOG, Action.MANAGE)])

    assert has_permission(principal, 'catalog:delete') is True
    assert has_permission(principal, 'orders:delete') is False


def test_an_admin_passes_without_any_grant() -> None:
    assert has_permission(_Principal(is_admin=True), 'anything:read') is True


@pytest.mark.parametrize('spec', ['catalog', ':read', 'catalog:fly'])
def test_a_malformed_spec_is_rejected(spec: str) -> None:
    with pytest.raises(ValueError):
        parse_permission(spec)
