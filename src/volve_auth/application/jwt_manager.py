from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Literal, cast, overload

import jwt

from volve_auth.application.ports import (
    AccessPayload,
    ConsumerAccessPayload,
    RefreshPayload,
    is_consumer_claims,
)
from volve_auth.domain import User
from volve_auth.domain.exceptions import (
    AccessTokenExpiredException,
    AuthUnauthorizedException,
    InvalidAccessTokenException,
)

MIN_SECRET_LENGTH = 32
_HMAC_ALGORITHMS = frozenset({'HS256', 'HS384', 'HS512'})


@dataclass(frozen=True, slots=True)
class JwtConfig:
    """Signing configuration.

    The two secrets must differ and be at least :data:`MIN_SECRET_LENGTH`
    characters: with one shared key, a refresh token would verify as an
    access token, and a short key can be brute-forced offline from any token.
    Generate each with ``secrets.token_urlsafe(48)``.
    """

    secret_key: str
    refresh_secret_key: str
    algorithm: str = 'HS256'
    access_token_minutes: int = 30
    refresh_token_minutes: int = 10080
    absolute_session_minutes: int | None = None

    def __post_init__(self) -> None:
        for name in ('secret_key', 'refresh_secret_key'):
            if len(getattr(self, name)) < MIN_SECRET_LENGTH:
                raise ValueError(
                    f'{name} must be at least {MIN_SECRET_LENGTH} characters'
                )
        if self.secret_key == self.refresh_secret_key:
            raise ValueError('secret_key and refresh_secret_key must differ')
        if self.algorithm not in _HMAC_ALGORITHMS:
            raise ValueError(f'algorithm must be one of {sorted(_HMAC_ALGORITHMS)}')
        if (
            self.absolute_session_minutes is not None
            and self.absolute_session_minutes <= 0
        ):
            raise ValueError('absolute_session_minutes must be positive')


@dataclass
class JWTManager:
    config: JwtConfig

    def create_access_token(
        self,
        to_encode: AccessPayload | ConsumerAccessPayload,
        expire_at: datetime,
        jti: str | None = None,
    ) -> str:
        """Creates a JWT access token."""
        dict_output = cast(dict[str, object], to_encode)
        encoded_jwt = jwt.encode(
            dict_output,
            self.config.secret_key,
            algorithm=self.config.algorithm,
        )
        return encoded_jwt

    def create_refresh_token(self, to_encode: RefreshPayload) -> str:
        """Creates a JWT refresh token."""
        dict_output = cast(dict[str, object], to_encode)
        encoded_jwt = jwt.encode(
            dict_output,
            self.config.refresh_secret_key,
            algorithm=self.config.algorithm,
        )
        return encoded_jwt

    @overload
    def decode_token(
        self, token: str, is_refresh: Literal[False] = False
    ) -> AccessPayload: ...

    @overload
    def decode_token(self, token: str, is_refresh: Literal[True]) -> RefreshPayload: ...

    def decode_token(
        self, token: str, is_refresh: bool = False
    ) -> AccessPayload | RefreshPayload:
        """Decodes a JWT token with automatic secret selection."""
        claims = jwt.decode(
            token,
            self.config.refresh_secret_key if is_refresh else self.config.secret_key,
            algorithms=[self.config.algorithm],
            options={'require': ['exp']},
        )
        return cast(AccessPayload | RefreshPayload, claims)

    def decode_consumer_token(self, token: str) -> ConsumerAccessPayload:
        """Decode a consumer credential, refusing anything that is not one.

        The signature is checked as usual, and then the discriminator has to
        be the consumer one: a staff token carries no ``type`` claim and is
        turned away here, before any database work, so the two credential kinds
        can never be mistaken for each other.
        """
        payload = self._decode(token)
        if not is_consumer_claims(payload):
            raise AuthUnauthorizedException('Not a consumer credential')
        return cast(ConsumerAccessPayload, payload)

    def decode_staff_token(
        self, token: str, *, detailed: bool = False
    ) -> AccessPayload:
        """Decode a staff access token, refusing a consumer credential.

        The counterpart of :meth:`decode_consumer_token`. The two token kinds
        share a signing key, so something has to keep them apart; this is
        where a consumer token is turned away before it is looked up as an
        account.
        """
        payload = self._decode(token, detailed=detailed)
        if is_consumer_claims(payload):
            if detailed:
                raise InvalidAccessTokenException('Not a staff credential')
            raise AuthUnauthorizedException('Not a staff credential')
        return cast(AccessPayload, payload)

    def _decode(self, token: str, *, detailed: bool = False) -> dict[str, object]:
        """Decode an access token, reporting a bad one as an unauthorized one.

        Signature, algorithm and expiry are all checked here; a token that
        fails any of them raises the same refusal whatever the cause, so the
        caller cannot tell them apart from the answer it gets back unless
        ``detailed=True`` is requested.
        """
        try:
            return jwt.decode(
                token,
                self.config.secret_key,
                algorithms=[self.config.algorithm],
                options={'require': ['exp']},
            )
        except jwt.ExpiredSignatureError as error:
            if detailed:
                raise AccessTokenExpiredException() from error
            raise AuthUnauthorizedException('Could not validate credentials') from error
        except jwt.PyJWTError as error:
            if detailed:
                raise InvalidAccessTokenException() from error
            raise AuthUnauthorizedException('Could not validate credentials') from error

    def get_expired_times(
        self, is_refresh=False
    ) -> tuple[timedelta, datetime, datetime]:
        token_expire_time = (
            self.config.refresh_token_minutes
            if is_refresh
            else self.config.access_token_minutes
        )
        expire_delta = timedelta(minutes=token_expire_time)
        issue_at = datetime.now(UTC)
        expire_at = issue_at + expire_delta
        return expire_delta, expire_at, issue_at

    def get_access_payload(
        self,
        user: User,
        fingerprint: str,
        access_expire_at: datetime,
        access_issue_at: datetime,
        sid: str | None = None,
    ) -> AccessPayload:
        payload: AccessPayload = {
            'sub': str(user.id),
            'stamp': user.security_stamp,
            'is_admin': bool(user.is_admin),
            'ftp': fingerprint,
            'exp': int(access_expire_at.timestamp()),
            'iat': int(access_issue_at.timestamp()),
        }
        if sid is not None:
            payload['sid'] = sid
        return payload

    def get_refresh_payload(
        self,
        user: User,
        fingerprint: str,
        jti: str,
        refresh_expire_at: datetime,
        refresh_issue_at: datetime,
    ) -> RefreshPayload:
        return {
            'sub': str(user.id),
            'jti': jti,
            'ftp': fingerprint,
            'exp': int(refresh_expire_at.timestamp()),
            'iat': int(refresh_issue_at.timestamp()),
        }
