from collections.abc import Sequence
from typing import Protocol

from volve_auth.rbac.models import Action, Permission


class PermissionHolder(Protocol):
    @property
    def is_admin(self) -> bool: ...

    @property
    def active_permissions(self) -> Sequence[Permission]: ...


def permission_spec(resource: str, action: Action) -> str:
    return f'{resource}:{action.value}'


def parse_permission(spec: str) -> tuple[str, Action]:
    resource, separator, action = spec.partition(':')
    if not separator or not resource:
        raise ValueError(f'Permission must look like resource:action, got {spec!r}')
    return resource, Action(action)


def has_permission(principal: PermissionHolder, spec: str) -> bool:
    """Whether the principal may do ``resource:action``; MANAGE covers any action."""
    if principal.is_admin:
        return True
    resource, action = parse_permission(spec)
    return any(
        str(grant.resource) == resource and grant.action in (action, Action.MANAGE)
        for grant in principal.active_permissions
    )
