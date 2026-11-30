from abc import ABC, abstractmethod
from collections.abc import Mapping
from typing import Final, Literal, NotRequired, Protocol, TypedDict
from uuid import UUID as PyUUID

from volve_auth.application.oauth_identity import OAuthIdentity
from volve_auth.application.repositories import IAuthRepository
from volve_auth.application.unit_of_work import UnitOfWorkScope
from volve_auth.domain.models import (
    ConsumerOtp,
    EmailOtp,
    ExchangeCode,
    ProviderName,
)


class StorageNotReadyError(Exception):
    """The backing store lacks a table or collection the call needs."""


class TokenData(TypedDict):
    access_token: str
    refresh_token: str
    token_type: str
    expire_in: int
    refresh_expire_in: int
    #: Set only on the responses that open a session from credentials.
    onboarding_required: NotRequired[bool]
    #: Set to True only when the user must change their password.
    must_change_password: NotRequired[bool]


class IOnboardingStatus(Protocol):
    """Answers whether a signed-in account still has to create its workspace."""

    async def is_required(self, user_id: PyUUID) -> bool: ...


#: Claim that marks a token as an end-consumer credential rather than a staff
#: one. A token that does not carry it is a staff token. Kept as a constant as
#: well as a literal in :class:`ConsumerAccessPayload`, which a type checker
#: will only accept spelled out.
CONSUMER_TOKEN_TYPE: Final = 'consumer'


class BasePayload(TypedDict):
    sub: str
    exp: int
    iat: int
    # Recorded at issue time and read by nobody: the guard never trusts it and
    # never looks for it. A credential with no client device behind it — the
    # consumer OTP login has none — carries nothing to fingerprint.
    ftp: NotRequired[str]


class AccessPayload(BasePayload):
    stamp: str
    # Informational only: authorization always re-reads the user from the DB.
    is_admin: NotRequired[bool]
    sid: NotRequired[str]


class ConsumerAccessPayload(BasePayload):
    """An end consumer who proved a phone number by OTP.

    Deliberately not an :class:`AccessPayload`. It carries no ``stamp``, so it
    can never be matched against a user's security stamp and never resolves to
    a staff identity, and its ``type`` lets a guard turn one away by reading
    the token alone, without a database round trip.
    """

    type: Literal['consumer']
    org_id: str


class RefreshPayload(BasePayload):
    jti: str


def is_consumer_claims(claims: Mapping[str, object]) -> bool:
    """Whether a decoded token body is a consumer credential."""
    return claims.get('type') == CONSUMER_TOKEN_TYPE


class IEmailProvider(ABC):
    @abstractmethod
    async def send_email(self, recipient: str, subject: str, body: str) -> None:
        pass


class IOauthProvider(ABC):
    provider_name: ProviderName

    @abstractmethod
    def begin(self, state: str) -> str:
        """The URL that sends the browser to the provider's consent screen."""

    @abstractmethod
    async def complete(self, code: str) -> OAuthIdentity:
        """Redeem the code and return the identity the provider vouches for."""


class IOauthProviderRegistry(ABC):
    """Pluggable OAuth provider registry.

    A single concrete provider can be looked up by name. New providers are
    registered at startup by the host.
    """

    @abstractmethod
    def get(self, provider: ProviderName) -> IOauthProvider:
        pass

    @abstractmethod
    def list_providers(self) -> list[ProviderName]:
        pass


class IConsumerOtpRepository(ABC):
    """Persistence for consumer one-time passwords.

    The repository stores and moves rows; it does not judge a candidate
    code. Whether a row is still usable is decided by the service, which
    owns the expiry, the attempt budget and the re-issue cooldown.
    """

    @abstractmethod
    async def find_by_phone(self, phone: str) -> ConsumerOtp | None:
        """The live code for this phone, if one exists."""
        pass

    @abstractmethod
    async def issue(self, otp: ConsumerOtp) -> ConsumerOtp:
        """Store a code for this phone, replacing any code already there."""
        pass

    @abstractmethod
    async def increment_attempts(self, phone: str) -> int | None:
        """Spend one verification attempt on this phone's code.

        Returns the attempt count after the increment, or None when the
        phone has no code left to spend it on.
        """
        pass

    @abstractmethod
    async def delete_by_phone(self, phone: str) -> bool:
        """Drop the phone's code. Returns True when a row was removed."""
        pass

    @abstractmethod
    async def purge_expired(self) -> int:
        """Drop every code whose expiry has passed. Returns the count removed.

        A code is only otherwise removed when its own phone comes back to use
        or replace it, so a number that is issued a code and never returns
        would keep that row for the life of the deployment.
        """
        pass


class IEmailCodeRepository(ABC):
    """Persistence for codes keyed by email address.

    Moves rows only; whether a candidate is acceptable is the service's call.
    """

    @abstractmethod
    async def find_by_email(self, email: str) -> EmailOtp | None:
        """The live code for this address, if one exists."""
        pass

    @abstractmethod
    async def find_by_link_token_hash(self, token_hash: str) -> EmailOtp | None:
        """The live code whose mailed link carries this token digest."""
        pass

    @abstractmethod
    async def issue(self, otp: EmailOtp) -> EmailOtp:
        """Store a code for this address, replacing any code already there."""
        pass

    @abstractmethod
    async def increment_attempts(self, email: str) -> int | None:
        """Spend one attempt; returns the new count, or None without a code."""
        pass

    @abstractmethod
    async def delete_by_email(self, email: str) -> bool:
        """Drop the address's code. Returns True when a row was removed."""
        pass

    @abstractmethod
    async def purge_expired(self) -> int:
        """Delete every code past its expiry; returns how many were removed."""
        pass


class IExchangeCodeRepository(ABC):
    """Persistence for the one-time codes a native app trades for tokens."""

    @abstractmethod
    async def issue(self, code: ExchangeCode) -> None:
        """Store a code."""
        pass

    @abstractmethod
    async def consume(self, code_hash: str) -> ExchangeCode | None:
        """Remove the code and return it, or None if there is none.

        Must be atomic (``DELETE ... RETURNING``, ``GETDEL``, ``findAndDelete``):
        of two parallel calls for one code, exactly one gets the row. The caller
        checks the expiry.
        """
        pass

    @abstractmethod
    async def purge_expired(self) -> int:
        """Delete every code past its expiry; returns how many were removed."""
        pass


class IEmailOtpRepository(IEmailCodeRepository):
    """Persistence for email verification codes."""


class IPasswordResetRepository(IEmailCodeRepository):
    """Persistence for password reset codes."""


class AuthUnitOfWork(UnitOfWorkScope, Protocol):
    """The unit of work the auth services open around each use case.

    The repository is reached through it rather than injected, so the session
    that reads a credential and the session that writes the session row are the
    same one.
    """

    auth: IAuthRepository
    consumer_otp: IConsumerOtpRepository
    email_otp: IEmailOtpRepository
    password_reset: IPasswordResetRepository
    exchange_code: IExchangeCodeRepository
