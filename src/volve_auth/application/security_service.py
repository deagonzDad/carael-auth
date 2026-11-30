import hmac
from dataclasses import dataclass
from uuid import UUID

from volve_auth.application.jwt_manager import JWTManager
from volve_auth.application.ports import AuthUnitOfWork
from volve_auth.domain.exceptions import (
    AccessTokenSessionRevokedException,
    AuthForbiddenException,
    AuthUnauthorizedException,
    IdentityDisabledException,
    IdentityNotFoundException,
    InvalidAccessTokenException,
    SecurityStampMismatchException,
)
from volve_auth.domain.models import User


@dataclass
class SecurityService:
    """🛡️ Agnostic Identity Service
    Responsible for validating and resolving user identities from tokens
    without any web-framework or storage dependencies.
    """

    jwt_manager: JWTManager
    uow: AuthUnitOfWork
    session_bound_access_tokens: bool = False
    detailed_session_errors: bool = False

    async def authenticate(self, token: str, org_id: UUID | None = None) -> User:
        """
        Identity Verification
        - Decodes JWT
        - Checks account existence
        - Validates Security Stamp (for session revocation)
        - Optionally validates session binding (``sid``)
        - Resolves permissions for the given org_id
        """
        try:
            # 1. Decode & Extract Basics. A consumer OTP credential is not an
            # account and is turned away here, before the lookup.
            payload = self.jwt_manager.decode_staff_token(
                token, detailed=self.detailed_session_errors
            )
            user_id = payload.get('sub')
            if not user_id:
                if self.detailed_session_errors:
                    raise InvalidAccessTokenException('Invalid token: missing subject')
                raise AuthUnauthorizedException('Invalid token: missing subject')

            sid_uuid: UUID | None = None
            if self.session_bound_access_tokens:
                raw_sid = payload.get('sid')
                if not isinstance(raw_sid, str) or not raw_sid:
                    if self.detailed_session_errors:
                        raise InvalidAccessTokenException(
                            'Invalid token: missing session id'
                        )
                    raise AuthUnauthorizedException('Invalid token: missing session id')
                try:
                    sid_uuid = UUID(raw_sid)
                except ValueError as err:
                    if self.detailed_session_errors:
                        raise InvalidAccessTokenException(
                            'Invalid token: malformed session id'
                        ) from err
                    raise AuthUnauthorizedException(
                        'Invalid token: malformed session id'
                    ) from err

            # 2. Resolve User from Database with permissions
            session_active = True
            async with self.uow:
                user = await self.uow.auth.find_by_id_with_permissions(
                    UUID(str(user_id)), org_id
                )
                if (
                    self.session_bound_access_tokens
                    and sid_uuid is not None
                    and user is not None
                    and user.id is not None
                ):
                    session_active = await self.uow.auth.is_session_active(
                        user.id, sid_uuid
                    )

            if not user or not user.id:
                if self.detailed_session_errors:
                    raise IdentityNotFoundException()
                raise AuthUnauthorizedException('Identity not found')

            if not user.is_active:
                if self.detailed_session_errors:
                    raise IdentityDisabledException()
                raise AuthUnauthorizedException('Account is disabled')

            if org_id and (not user.is_admin and not user.memberships):
                # The identity is valid, so this is not a session failure: a 401
                # would make clients sign the user out. The code tells them to
                # onboard or pick another organization instead.
                raise AuthForbiddenException(
                    'Not a member of this organization',
                    details={'code': 'NOT_ORG_MEMBER'},
                )

            # 3. Security Stamp Validation
            # This ensures that if a user changes their password/revokes sessions,
            # old tokens become immediately invalid even if they haven't expired.
            # Decision (2026-10-12): the payload stays signed, not encrypted. It
            # carries identifiers only, so JWE would add per-request cost for
            # no stated threat.
            token_stamp = payload.get('stamp')
            if not isinstance(token_stamp, str) or not hmac.compare_digest(
                token_stamp, user.security_stamp
            ):
                if self.detailed_session_errors:
                    raise SecurityStampMismatchException()
                raise AuthUnauthorizedException('Session expired or invalidated')

            if self.session_bound_access_tokens and not session_active:
                if self.detailed_session_errors:
                    raise AccessTokenSessionRevokedException()
                raise AuthUnauthorizedException('Session has been revoked')

            return user
        except (AuthUnauthorizedException, AuthForbiddenException):
            # Re-raise explicit security failures
            raise
        except Exception as e:
            # Wrap unexpected failures (decoded errors, etc.) as Unauthorized
            if self.detailed_session_errors:
                raise InvalidAccessTokenException() from e
            raise AuthUnauthorizedException('Could not validate credentials') from e
