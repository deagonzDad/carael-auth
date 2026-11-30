from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from itertools import count
from uuid import UUID, uuid4

from volve_auth.application.repositories import IAuthRepository
from volve_auth.domain.models import (
    Account,
    DeviceSession,
    ProviderName,
    RefreshToken,
    User,
)


def _now() -> datetime:
    return datetime.now(UTC)


@dataclass
class _SessionRow:
    id: UUID
    user_id: UUID
    expires_at: datetime
    user_agent: str | None
    forwarded_ip: str | None
    device_id: str | None
    sequence: int
    family_id: UUID | None = None
    session_started_at: datetime | None = None
    created_at: datetime = field(default_factory=_now)
    revoked_at: datetime | None = None


class InMemoryAuthRepository(IAuthRepository):
    """Users, sessions and accounts in dictionaries.

    Mirrors the behavior the repository contracts pin down. Permissions are not
    modeled: ``find_by_id_with_permissions`` returns the user as stored, so
    tests that need roles set ``system_role`` or ``memberships`` on the user.
    """

    def __init__(self) -> None:
        self.users: dict[UUID, User] = {}
        self._sessions: dict[UUID, _SessionRow] = {}
        self._accounts: dict[tuple[str, str], Account] = {}
        self._sequence = count(1)
        self._account_ids = count(1)

    # --- users ---------------------------------------------------------------

    async def save(self, user: User) -> User:
        user_id = user.id or uuid4()
        stored = replace(user, id=user_id, updated_at=_now())
        self.users[user_id] = stored
        return stored

    async def find_by_email(self, email: str) -> User | None:
        return next((u for u in self.users.values() if u.email == email), None)

    async def find_by_id(self, user_id: UUID) -> User | None:
        return self.users.get(user_id)

    async def find_by_id_with_permissions(
        self, user_id: UUID, org_id: UUID | None = None
    ) -> User | None:
        return self.users.get(user_id)

    async def find_by_verification_token(self, token: str) -> User | None:
        return next(
            (u for u in self.users.values() if u.email_verification_token == token),
            None,
        )

    async def exists_by_email(self, email: str) -> bool:
        return await self.find_by_email(email) is not None

    async def update_password(
        self,
        user_id: UUID,
        hashed_password: str,
        changed_at: datetime | None = None,
    ) -> None:
        user = self.users[user_id]
        user.password = hashed_password
        user.password_changed_at = changed_at
        user.must_change_password = False

    async def update_verification_status(
        self, user_id: UUID, is_verified: bool
    ) -> None:
        self.users[user_id].is_email_verified = is_verified

    async def update_verification_token(self, user_id: UUID, token: str | None) -> None:
        self.users[user_id].email_verification_token = token

    async def rotate_security_stamp(self, user_id: UUID) -> None:
        self.users[user_id].security_stamp = uuid4().hex

    # --- sessions ------------------------------------------------------------

    async def create_refresh_token_session(
        self,
        user_id: UUID,
        expires_at: datetime,
        user_agent: str | None = None,
        forwarded_ip: str | None = None,
        device_id: str | None = None,
        family_id: UUID | None = None,
        session_started_at: datetime | None = None,
    ) -> UUID:
        now = _now()
        row_id = uuid4()
        row = _SessionRow(
            id=row_id,
            user_id=user_id,
            expires_at=expires_at,
            user_agent=user_agent,
            forwarded_ip=forwarded_ip,
            device_id=device_id,
            sequence=next(self._sequence),
            family_id=family_id or row_id,
            session_started_at=session_started_at or now,
            created_at=now,
        )
        self._sessions[row.id] = row
        return row.id

    async def find_refresh_token_by_jti(self, jti: UUID) -> RefreshToken | None:
        row = self._sessions.get(jti)
        if row is None:
            return None
        return RefreshToken(
            id=row.id,
            user_id=row.user_id,
            expires_at=row.expires_at,
            revoked_at=row.revoked_at,
            user_agent=row.user_agent,
            forwarded_ip=row.forwarded_ip,
            family_id=row.family_id,
            session_started_at=row.session_started_at,
            created_at=row.created_at,
        )

    async def revoke_refresh_token_by_jti(self, jti: UUID) -> bool:
        row = self._sessions.get(jti)
        if row is None or row.revoked_at is not None:
            return False
        row.revoked_at = _now()
        return True

    async def revoke_all_user_tokens(self, user_id: UUID) -> None:
        for row in self._live(user_id):
            row.revoked_at = _now()

    async def revoke_other_user_tokens(
        self, user_id: UUID, keep_session_id: UUID
    ) -> None:
        for row in self._live(user_id):
            if row.id != keep_session_id and row.family_id != keep_session_id:
                row.revoked_at = _now()

    async def revoke_session_family(self, user_id: UUID, family_id: UUID) -> None:
        for row in self._live(user_id):
            if row.family_id == family_id or row.id == family_id:
                row.revoked_at = _now()

    async def is_session_active(self, user_id: UUID, session_id: UUID) -> bool:
        now = _now()
        return any(
            r.expires_at > now and (r.id == session_id or r.family_id == session_id)
            for r in self._live(user_id)
        )

    async def delete_expired_tokens(self, days: int) -> None:
        now = _now()
        threshold = now - timedelta(days=days)
        for jti, row in list(self._sessions.items()):
            revoked_long_ago = row.revoked_at is not None and row.revoked_at < threshold
            if row.expires_at < now or revoked_long_ago:
                del self._sessions[jti]

    async def list_active_sessions(self, user_id: UUID) -> list[DeviceSession]:
        now = _now()
        rows = sorted(
            (r for r in self._live(user_id) if r.expires_at > now),
            key=lambda r: r.sequence,
            reverse=True,
        )
        return [
            DeviceSession(
                id=r.id,
                user_id=r.user_id,
                expires_at=r.expires_at,
                revoked_at=r.revoked_at,
                user_agent=r.user_agent,
                forwarded_ip=r.forwarded_ip,
                device_id=r.device_id,
                family_id=r.family_id,
                created_at=r.created_at,
            )
            for r in rows
        ]

    async def revoke_device_session(self, user_id: UUID, session_id: UUID) -> bool:
        row = self._sessions.get(session_id)
        if row is not None:
            if row.user_id != user_id or row.revoked_at is not None:
                return False
            row.revoked_at = _now()
            return True
        revoked = False
        for candidate in self._live(user_id):
            if candidate.family_id == session_id:
                candidate.revoked_at = _now()
                revoked = True
        return revoked

    async def find_session_by_client(
        self, user_id: UUID, user_agent: str | None, device_id: str | None
    ) -> UUID | None:
        matches = [
            r
            for r in self._sessions.values()
            if r.user_id == user_id
            and r.user_agent == user_agent
            and r.device_id == device_id
        ]
        return max(matches, key=lambda r: r.sequence).id if matches else None

    def _live(self, user_id: UUID) -> list[_SessionRow]:
        return [
            r
            for r in self._sessions.values()
            if r.user_id == user_id and r.revoked_at is None
        ]

    # --- accounts ------------------------------------------------------------

    async def link_oauth_account(
        self,
        user_id: UUID,
        provider: ProviderName,
        provider_account_id: str,
        access_token: str | None = None,
        refresh_token: str | None = None,
        expires_at: datetime | None = None,
        token_type: str | None = None,
        scope: str | None = None,
        id_token: str | None = None,
        session_state: str | None = None,
    ) -> Account:
        key = (provider, provider_account_id)
        existing = self._accounts.get(key)
        account = Account(
            id=existing.id if existing else next(self._account_ids),
            user_id=user_id,
            provider=provider,
            provider_account_id=provider_account_id,
            access_token=access_token,
            refresh_token=refresh_token,
            expires_at=expires_at,
            token_type=token_type,
            scope=scope,
            id_token=id_token,
            session_state=session_state,
            created_at=existing.created_at if existing else _now(),
            updated_at=_now(),
        )
        self._accounts[key] = account
        return account

    async def find_account_by_provider(
        self, provider: ProviderName, provider_account_id: str
    ) -> Account | None:
        return self._accounts.get((provider, provider_account_id))

    async def list_user_accounts(self, user_id: UUID) -> list[Account]:
        return [a for a in self._accounts.values() if a.user_id == user_id]
