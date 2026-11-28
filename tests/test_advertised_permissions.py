"""What the API publishes as a user's permissions must match what it admits.

The guard lets an admin through every RBAC check whether or not a role granted
anything, so publishing only granted roles would tell a client to hide
controls the API serves. These pin the two together.
"""

from uuid import uuid4

from volve_auth.domain.models import OrganizationMember, User
from volve_auth.rbac.models import Action, Permission, Resource, Role


def _user(*, is_admin: bool = False, role: Role | None = None) -> User:
    memberships = (
        [OrganizationMember(id=uuid4(), organization_id=uuid4(), role=role)]
        if role
        else []
    )
    return User(
        email='someone@example.com',
        password='irrelevant',
        is_admin=is_admin,
        memberships=memberships,
    )


def _role(*permissions: tuple[Resource, Action]) -> Role:
    return Role(
        id=None,
        name='test',
        permissions=[Permission(resource=r, action=a) for r, a in permissions],
    )


def test_non_admin_advertises_exactly_the_granted_permissions():
    user = _user(role=_role((Resource.LOYALTY, Action.READ)))

    assert [(p.resource, p.action) for p in user.advertised_permissions] == [
        (Resource.LOYALTY, Action.READ)
    ]


def test_non_admin_without_roles_advertises_nothing():
    assert _user().advertised_permissions == []


def test_admin_advertises_every_resource_paired_with_every_action():
    user = _user(is_admin=True)

    advertised = {(p.resource, p.action) for p in user.advertised_permissions}

    assert advertised == {(r, a) for r in Resource for a in Action}


def test_admin_with_no_membership_still_advertises_the_full_set():
    """The case that used to diverge: an admin holding no granted role."""
    user = _user(is_admin=True, role=None)

    assert user.advertised_permissions


def test_admin_advertisement_ignores_granted_roles():
    """An admin is the full set regardless of what roles they happen to hold."""
    admin = _user(is_admin=True, role=_role((Resource.LOYALTY, Action.READ)))

    assert len(admin.advertised_permissions) == len(Resource) * len(Action)


def test_admin_advertisement_covers_the_manage_superset():
    """MANAGE satisfies every action in the guard, so it must be published."""
    user = _user(is_admin=True)

    advertised = {(p.resource, p.action) for p in user.advertised_permissions}

    for resource in Resource:
        assert (resource, Action.MANAGE) in advertised
        for action in Action:
            assert (resource, action) in advertised


def test_granted_permissions_are_not_mutated_by_advertisement():
    """Reading the advertised set must not alter what was actually granted."""
    role = _role((Resource.LOYALTY, Action.READ))
    user = _user(is_admin=True, role=role)

    _advertised = user.advertised_permissions

    assert [(p.resource, p.action) for p in user.active_permissions] == [
        (Resource.LOYALTY, Action.READ)
    ]
