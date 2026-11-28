from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum, StrEnum


class Action(Enum):
    CREATE = 'create'
    READ = 'read'
    UPDATE = 'update'
    DELETE = 'delete'
    MANAGE = 'manage'


class Resource(StrEnum):
    """Built-in resources; any other resource is a plain string."""

    USERS = 'users'
    ORGANIZATIONS = 'organizations'
    CATALOG = 'catalog'
    SALES = 'sales'
    ORDERS = 'orders'
    CUSTOMERS = 'customers'
    LOYALTY = 'loyalty'
    RBAC = 'rbac'


class RoleScope(Enum):
    SYSTEM = 'system'
    ORGANIZATION = 'organization'


@dataclass
class Permission:
    id: int | None = field(default=None)
    resource: Resource | str | None = field(default=None)
    action: Action | None = field(default=None)
    name: str | None = field(default=None)
    description: str | None = field(default=None)


@dataclass
class Role:
    id: int | None = field(default=None)
    name: str | None = field(default=None)
    scope: RoleScope = field(default=RoleScope.ORGANIZATION)
    description: str | None = field(default=None)
    permissions: list[Permission] = field(default_factory=list)
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = field(default_factory=lambda: datetime.now(UTC))
