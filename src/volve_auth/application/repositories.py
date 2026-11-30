from abc import ABC, abstractmethod
from datetime import UTC, datetime
from uuid import UUID as PyUUID

from volve_auth.domain.models import (
    Account,
    DeviceSession,
    ProviderName,
    RefreshToken,
    User,
)


class IUserRepository(ABC):
    """Lookup and mutation of user credentials and verification state."""

    @abstractmethod
    async def update_password(
        self,
        user_id: PyUUID,
        hashed_password: str,
        changed_at: datetime | None = None,
    ) -> None:
        """Store a new password, stamping ``changed_at`` when it is given."""
        pass

    @abstractmethod
    async def save(self, user: User) -> User:
        pass

    @abstractmethod
    async def find_by_email(self, email: str) -> User | None:
        pass

    @abstractmethod
    async def find_by_id(self, user_id: PyUUID) -> User | None:
        pass

    @abstractmethod
    async def find_by_id_with_permissions(
        self, user_id: PyUUID, org_id: PyUUID | None = None
    ) -> User | None:
        pass

    @abstractmethod
    async def find_by_verification_token(self, token: str) -> User | None:
        pass

    @abstractmethod
    async def exists_by_email(self, email: str) -> bool:
        pass

    @abstractmethod
    async def update_verification_status(
        self, user_id: PyUUID, is_verified: bool
    ) -> None:
        pass

    @abstractmethod
    async def update_verification_token(
        self, user_id: PyUUID, token: str | None
    ) -> None:
        pass

    @abstractmethod
    async def rotate_security_stamp(self, user_id: PyUUID) -> None:
        pass


class ISessionRepository(ABC):
    """Refresh-token sessions and the devices they belong to."""

    @abstractmethod
    async def create_refresh_token_session(
        self,
        user_id: PyUUID,
        expires_at: datetime,
        user_agent: str | None = None,
        forwarded_ip: str | None = None,
        device_id: str | None = None,
        family_id: PyUUID | None = None,
        session_started_at: datetime | None = None,
    ) -> PyUUID:
        """Creates a refresh token session and returns its unique JTI (ID)."""
        pass

    @abstractmethod
    async def find_refresh_token_by_jti(self, jti: PyUUID) -> RefreshToken | None:
        pass

    @abstractmethod
    async def revoke_refresh_token_by_jti(self, jti: PyUUID) -> bool:
        """Revoke one refresh token, reporting whether this call did it.

        Must be an atomic compare-and-set: return ``True`` only when this call
        moved the row from live to revoked, and ``False`` when it was already
        revoked or does not exist. For SQL that is a single
        ``UPDATE ... SET revoked_at = now() WHERE jti = :jti AND revoked_at IS
        NULL`` and a check of the affected row count; a read followed by a
        write lets two parallel refreshes of one token both succeed.
        """
        pass

    @abstractmethod
    async def revoke_all_user_tokens(self, user_id: PyUUID) -> None:
        pass

    @abstractmethod
    async def revoke_other_user_tokens(
        self, user_id: PyUUID, keep_session_id: PyUUID
    ) -> None:
        """Revoke every live session of the user except the one named.

        There is deliberately no way to ask for "all of them": keeping the
        caller's own session alive is the whole point of this call, and a
        signature that can be handed a missing id would quietly sign that
        caller out instead.
        """
        pass

    @abstractmethod
    async def delete_expired_tokens(self, days: int) -> None:
        """Deletes tokens that are expired or revoked for more than 'days'."""
        pass

    @abstractmethod
    async def list_active_sessions(self, user_id: PyUUID) -> list[DeviceSession]:
        """Return non-revoked, non-expired sessions for the user."""
        pass

    @abstractmethod
    async def revoke_device_session(self, user_id: PyUUID, session_id: PyUUID) -> bool:
        """Revoke a single session belonging to the user.

        Returns True if a session row was updated.
        """
        pass

    @abstractmethod
    async def find_session_by_client(
        self, user_id: PyUUID, user_agent: str | None, device_id: str | None
    ) -> PyUUID | None:
        """Return the newest session opened from one client, or None.

        The access token carries no session id, only the fingerprint its
        client produced, so the client is what identifies the session a
        request arrives on. Revoked and expired rows count: a token minted
        before the last refresh outlives the row it came from, and the caller
        holding it is still the one to keep signed in.
        """
        pass

    async def revoke_session_family(self, user_id: PyUUID, family_id: PyUUID) -> None:
        """Revoke every live session belonging to ``family_id`` for ``user_id``.

        Backends that do not yet track ``family_id`` fall back to revoking all
        user tokens.
        """
        await self.revoke_all_user_tokens(user_id)

    async def is_session_active(self, user_id: PyUUID, session_id: PyUUID) -> bool:
        """Return True if ``session_id`` (jti or family_id) has a live session."""
        token = await self.find_refresh_token_by_jti(session_id)
        if token is None or token.user_id != user_id:
            return False
        return token.revoked_at is None and token.expires_at > datetime.now(UTC)


class IAccountRepository(ABC):
    """OAuth identities linked to a user (Auth.js multi-account model)."""

    @abstractmethod
    async def link_oauth_account(
        self,
        user_id: PyUUID,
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
        """Insert/upsert a (provider, provider_account_id) row for a user."""
        pass

    @abstractmethod
    async def find_account_by_provider(
        self,
        provider: ProviderName,
        provider_account_id: str,
    ) -> Account | None:
        pass

    @abstractmethod
    async def list_user_accounts(self, user_id: PyUUID) -> list[Account]:
        pass


class IAuthRepository(IUserRepository, ISessionRepository, IAccountRepository):
    """Everything the auth services need from one backend, as one object."""
