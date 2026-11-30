from collections.abc import Callable, Sequence
from typing import Protocol

from volve_auth.rbac.models import Action, Permission

PermissionMatcher = Callable[[Permission, str], bool]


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


def has_permission(
    principal: PermissionHolder,
    spec: str,
    *,
    admin_bypass: bool = True,
    permission_matcher: PermissionMatcher | None = None,
) -> bool:
    """Whether the principal may do ``resource:action``; MANAGE covers any action."""
    if admin_bypass and principal.is_admin:
        return True
    if permission_matcher is not None:
        return any(
            permission_matcher(grant, spec) for grant in principal.active_permissions
        )
    resource, action = parse_permission(spec)
    return any(
        str(grant.resource) == resource and grant.action in (action, Action.MANAGE)
        for grant in principal.active_permissions
    )
