from uuid import uuid4

from volve_auth.domain.models import OrganizationMember, User
from volve_auth.rbac.models import Action, Permission, Resource, Role
from volve_auth.rbac.policy import has_permission


def test_admin_bypass_flag_in_has_permission() -> None:
    admin = User(email='admin@example.com', password='hash', is_admin=True)
    assert has_permission(admin, 'orders:delete') is True
    assert has_permission(admin, 'orders:delete', admin_bypass=False) is False

    admin_with_perm = User(
        email='admin@example.com',
        password='hash',
        is_admin=True,
        system_role=Role(
            permissions=[Permission(id=1, resource=Resource.ORDERS, action=Action.READ)]
        ),
    )
    assert has_permission(admin_with_perm, 'orders:read', admin_bypass=False) is True
    assert (
        has_permission(admin_with_perm, 'orders:delete', admin_bypass=False) is False
    )


def test_custom_permission_matcher_in_has_permission() -> None:
    user = User(
        email='u@example.com',
        password='hash',
        system_role=Role(
            permissions=[Permission(id=1, name='billing:*')]
        ),
    )

    def wildcard_matcher(grant: Permission, spec: str) -> bool:
        if grant.name and grant.name.endswith(':*'):
            prefix = grant.name[:-1]
            return spec.startswith(prefix)
        return grant.name == spec

    assert (
        has_permission(user, 'billing:refund', permission_matcher=wildcard_matcher)
        is True
    )
    assert (
        has_permission(user, 'orders:read', permission_matcher=wildcard_matcher)
        is False
    )


def test_permission_identity_preserves_unkeyed_permissions() -> None:
    p1 = Permission(resource=Resource.ORDERS, action=Action.READ)
    p2 = Permission(resource=Resource.CATALOG, action=Action.READ)
    p3 = Permission(resource=Resource.ORDERS, action=Action.READ)

    # Default deduplication by p.id collapses all id=None permissions.
    default_user = User(
        email='u@example.com',
        password='hash',
        system_role=Role(permissions=[p1, p2, p3]),
    )
    assert len(default_user.active_permissions) == 1

    custom_user = User(
        email='u@example.com',
        password='hash',
        system_role=Role(permissions=[p1, p2, p3]),
        permission_identity=lambda p: (p.resource, p.action, p.name),
    )
    assert len(custom_user.active_permissions) == 2


def test_scope_to_current_organization_filters_memberships() -> None:
    org_a = uuid4()
    org_b = uuid4()
    perm_sys = Permission(id=1, resource=Resource.USERS, action=Action.READ)
    perm_a = Permission(id=2, resource=Resource.ORDERS, action=Action.READ)
    perm_b = Permission(id=3, resource=Resource.SALES, action=Action.MANAGE)

    memberships = [
        OrganizationMember(
            id=uuid4(), organization_id=org_a, role=Role(permissions=[perm_a])
        ),
        OrganizationMember(
            id=uuid4(), organization_id=org_b, role=Role(permissions=[perm_b])
        ),
    ]

    # Default (v0.1.0): all memberships included regardless of current_organization_id
    default_user = User(
        email='u@example.com',
        password='hash',
        system_role=Role(permissions=[perm_sys]),
        memberships=memberships,
        current_organization_id=org_a,
    )
    assert len(default_user.active_permissions) == 3

    # Scoped: only system_role + org_a membership
    scoped_user = User(
        email='u@example.com',
        password='hash',
        system_role=Role(permissions=[perm_sys]),
        memberships=memberships,
        current_organization_id=org_a,
        scope_to_current_organization=True,
    )
    assert {p.id for p in scoped_user.active_permissions} == {1, 2}
    assert has_permission(scoped_user, 'orders:read') is True
    assert has_permission(scoped_user, 'sales:read') is False
