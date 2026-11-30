from collections.abc import Callable, Hashable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from uuid import UUID as PyUUID
from uuid import uuid4

from volve_auth.domain.exceptions import AuthBadRequestException
from volve_auth.rbac.models import Action, Permission, Resource, Role


@dataclass(frozen=True, slots=True)
class PasswordPolicy:
    """Configurable password complexity rules for registration, change, and reset."""

    min_length: int = 8
    max_length: int | None = None
    require_uppercase: bool = False
    require_lowercase: bool = False
    require_digit: bool = False
    require_special: bool = False
    special_chars: str = '!@#$%^&*()-_=+[]{};:,.<>/?\\|`~'
    forbid_reuse: bool = False

    def validate(self, password: str) -> None:
        if len(password) < self.min_length:
            raise AuthBadRequestException(
                f'Password must be at least {self.min_length} characters',
                details={'code': 'PASSWORD_TOO_SHORT'},
            )
        if self.max_length is not None and len(password) > self.max_length:
            raise AuthBadRequestException(
                f'Password must be at most {self.max_length} characters',
                details={'code': 'PASSWORD_TOO_LONG'},
            )
        if self.require_uppercase and not any(c.isupper() for c in password):
            raise AuthBadRequestException(
                'Password must contain an uppercase letter',
                details={'code': 'PASSWORD_POLICY_VIOLATION'},
            )
        if self.require_lowercase and not any(c.islower() for c in password):
            raise AuthBadRequestException(
                'Password must contain a lowercase letter',
                details={'code': 'PASSWORD_POLICY_VIOLATION'},
            )
        if self.require_digit and not any(c.isdigit() for c in password):
            raise AuthBadRequestException(
                'Password must contain a digit',
                details={'code': 'PASSWORD_POLICY_VIOLATION'},
            )
        if self.require_special and not any(c in self.special_chars for c in password):
            raise AuthBadRequestException(
                'Password must contain a special character',
                details={'code': 'PASSWORD_POLICY_VIOLATION'},
            )


class OAuthProviderName(StrEnum):
    """Built-in provider identifiers; any other provider is a plain string."""

    GOOGLE = 'google'


ProviderName = str


@dataclass
class OrganizationMember:
    id: PyUUID
    organization_id: PyUUID
    role: Role | None = None


@dataclass
class User:
    email: str
    password: str
    full_name: str | None = field(default=None)
    id: PyUUID | None = field(default=None)
    is_active: bool = field(default=True)
    is_admin: bool = field(default=False)
    is_email_verified: bool = field(default=False)
    email_verification_token: str | None = field(default=None)
    google_id: str | None = field(default=None)
    security_stamp: str = field(default_factory=lambda: uuid4().hex)
    #: Set when a password is chosen or replaced; null for an account that has
    #: never had one, provider-only sign-ins included.
    password_changed_at: datetime | None = field(default=None)
    must_change_password: bool = field(default=False)
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    system_role: Role | None = None
    memberships: list[OrganizationMember] = field(default_factory=list)
    current_organization_id: PyUUID | None = field(default=None)
    scope_to_current_organization: bool = field(default=False)
    permission_identity: Callable[[Permission], Hashable] | None = field(default=None)

    def resolve_permissions(
        self,
        *,
        scope_to_current_organization: bool | None = None,
        permission_identity: Callable[[Permission], Hashable] | None = None,
    ) -> list[Permission]:
        """Resolve deduplicated permissions for this user."""
        scope_org = (
            self.scope_to_current_organization
            if scope_to_current_organization is None
            else scope_to_current_organization
        )
        identity_fn = (
            self.permission_identity
            if permission_identity is None
            else permission_identity
        )
        perms: list[Permission] = []
        if self.system_role and self.system_role.permissions:
            perms.extend(self.system_role.permissions)

        for m in self.memberships:
            if (
                scope_org
                and self.current_organization_id is not None
                and m.organization_id != self.current_organization_id
            ):
                continue
            if m.role and m.role.permissions:
                perms.extend(m.role.permissions)

        if identity_fn is None:
            return list({p.id: p for p in perms}.values())
        return list({identity_fn(p): p for p in perms}.values())

    @property
    def active_permissions(self) -> list[Permission]:
        return self.resolve_permissions()

    @property
    def advertised_permissions(self) -> list[Permission]:
        """What this user may actually do, for publication to a client.

        :attr:`active_permissions` reports what was *granted*. That is not the
        same as what is *permitted*: the guard lets an admin through every
        RBAC check whether or not a role granted anything, so an admin with no
        membership holds nothing yet is allowed everything. Publishing
        ``active_permissions`` alone would tell a client to hide controls the
        API will happily serve.

        So an admin is published the full cross product of every resource and
        action, and the array a client gates on becomes self-sufficient. The
        admin bypass stays in the guard, which is the only place entitled to
        make it; this is a description of that decision, not a second one.
        """
        if not self.is_admin:
            return self.active_permissions
        return [Permission(resource=r, action=a) for r in Resource for a in Action]


@dataclass
class Account:
    """Linked OAuth identity attached to a local User.

    Follows the Auth.js canonical data model so a single User can authenticate
    through multiple providers (google today, others pluggable later).
    """

    user_id: PyUUID
    provider: ProviderName
    provider_account_id: str
    id: int | None = field(default=None)
    access_token: str | None = field(default=None)
    refresh_token: str | None = field(default=None)
    expires_at: datetime | None = field(default=None)
    token_type: str | None = field(default=None)
    scope: str | None = field(default=None)
    id_token: str | None = field(default=None)
    session_state: str | None = field(default=None)
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass
class DeviceSession:
    """An active device-bound refresh-token session.

    Mirrors the Auth.js `Session` row: one row per logged-in device, so a user
    can list and revoke sessions individually.
    """

    id: PyUUID
    user_id: PyUUID
    session_token: str | None = field(default=None)
    expires_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    revoked_at: datetime | None = field(default=None)
    user_agent: str | None = field(default=None)
    forwarded_ip: str | None = field(default=None)
    device_id: str | None = field(default=None)
    family_id: PyUUID | None = field(default=None)
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))


# Kept for backwards compatibility with existing call sites during the
# RefreshTokenTable → SessionTable evolution. New code should use DeviceSession.
@dataclass
class RefreshToken:
    id: PyUUID
    user_id: PyUUID
    expires_at: datetime
    revoked_at: datetime | None = None
    user_agent: str | None = None
    forwarded_ip: str | None = None
    family_id: PyUUID | None = None
    session_started_at: datetime | None = None
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass
class ConsumerOtp:
    """A one-time password issued for a consumer phone number.

    `code_hash` is the hex digest of the code, never the code itself: the
    plaintext exists only in the request that issued it, so a leaked table
    cannot be replayed. `attempts` counts the failed verifications already
    spent on this row.
    """

    phone: str
    code_hash: str
    expires_at: datetime
    id: int | None = None
    attempts: int = 0
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass
class ExchangeCode:
    """A one-time code that a native app trades for tokens.

    Only the SHA-256 digest of the code is stored. `code_challenge` is the
    app's PKCE challenge: the code is useless without the verifier it came from.
    """

    code_hash: str
    user_id: PyUUID
    code_challenge: str
    expires_at: datetime
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass
class EmailOtp:
    """A one-time code issued to prove control of an email address.

    Same contract as :class:`ConsumerOtp`: only the SHA-256 digest of the code
    is stored, and `attempts` counts the failed verifications already spent.

    `link_token_hash` is the digest of a second, high-entropy secret mailed as
    a one-click link. It is a way to redeem the same row, so the row's expiry
    and single use cover both the code and the link.
    """

    email: str
    code_hash: str
    expires_at: datetime
    link_token_hash: str | None = None
    id: int | None = None
    attempts: int = 0
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
