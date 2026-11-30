from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import UUID

from volve_auth.application.email_templates import EmailTemplates
from volve_auth.application.email_verification_service import normalize_email
from volve_auth.application.link_token_challenge import (
    consume_code,
    issue_challenge,
    link_with_token,
    redeem_link_token,
)
from volve_auth.application.ports import (
    AuthUnitOfWork,
    IEmailProvider,
    StorageNotReadyError,
)
from volve_auth.domain.exceptions import (
    AuthBadRequestException,
    AuthUnauthorizedException,
    InvalidOtpException,
    OtpTooFrequentException,
)
from volve_auth.domain.models import PasswordPolicy
from volve_auth.internal.password_hasher import PasswordService

#: Shorter than a verification code: a reset hands over the account.
PASSWORD_RESET_LIFETIME = timedelta(minutes=10)


def _utc_now() -> datetime:
    return datetime.now(UTC)


@dataclass
class PasswordResetService:
    """Lets an account holder choose a new password after proving the mailbox.

    Mirrors :class:`EmailVerificationService`: only the digest of the code is
    stored, a code expires, is single use, has a bounded attempt budget, and an
    address inside the cooldown cannot be issued another. A successful reset
    also ends every session the account holds, so whoever had the old password
    is signed out with it.
    """

    uow: AuthUnitOfWork
    email_provider: IEmailProvider
    password_service: PasswordService
    app_name: str | None = None
    #: Frontend page the mailed link opens; without it the email carries the
    #: code only.
    reset_url: str | None = None
    #: Email markup and subjects; the neutral packaged default when ``None``.
    templates: EmailTemplates | None = None
    #: Optional password complexity policy enforced on reset / set-password.
    password_policy: PasswordPolicy | None = None
    #: Lifetime of issued password-reset codes and link tokens.
    reset_lifetime: timedelta = PASSWORD_RESET_LIFETIME
    #: Clock used for challenge issuance, expiry checks, and password timestamps.
    clock: Callable[[], datetime] = _utc_now

    async def request(self, email: str) -> None:
        """Mail a reset code to an active account; otherwise do nothing.

        The outcome is deliberately the same for an unknown address, a disabled
        account and one still inside the cooldown, so this public endpoint
        cannot be used to learn which addresses are registered.
        """
        key = normalize_email(email)
        async with self.uow:
            user = await self.uow.auth.find_by_email(key)
        if user is None or not user.is_active:
            return
        try:
            await self._send_code(key, email)
        except OtpTooFrequentException:
            return

    async def request_for_account(self, user_id: UUID) -> None:
        """Mail a code to a signed-in account's own address.

        For an account that has no password (it only signs in with SSO) there is
        no current password to ask for, so owning the mailbox is the proof. It
        also works for an account that has one. The caller is already signed in,
        so nothing here hides whether the account exists.
        """
        async with self.uow:
            user = await self.uow.auth.find_by_id(user_id)
        if user is None or not user.is_active:
            raise AuthUnauthorizedException('User identity is not initialized')
        # An address inside the cooldown raises OtpTooFrequentException: the
        # caller is signed in, so there is nothing to hide and it can say when
        # to retry.
        await self._send_code(normalize_email(user.email), user.email)

    async def set_password_with_code(
        self,
        user_id: UUID,
        candidate: str,
        new_password: str,
        user_agent: str | None,
        device_id: str | None = None,
        *,
        keep_session_id: UUID | None = None,
    ) -> None:
        """Set or replace a signed-in account's password using the mailed code.

        Like ``AuthService.change_password`` the caller's own session survives
        and every other one ends, the security stamp rotates, and the client
        must identify its session. Unlike it, no current password is needed.
        A request that names no known session is refused before the code is
        spent, so the code is not wasted. Wrong, expired and exhausted codes all
        raise :class:`InvalidOtpException`, after the scope commits so the spent
        attempt is recorded.
        """
        if self.password_policy is not None:
            self.password_policy.validate(new_password)
        changed = False
        unknown_client = False
        async with self.uow:
            repository = self.uow.auth
            user = await repository.find_by_id(user_id)
            if user is None or user.id is None or not user.is_active:
                raise AuthUnauthorizedException('User identity is not initialized')

            resolved_keep_id = (
                keep_session_id
                if keep_session_id is not None
                else await repository.find_session_by_client(
                    user_id, user_agent, device_id
                )
            )
            if resolved_keep_id is None:
                unknown_client = True
            elif await self._consume(normalize_email(user.email), candidate):
                await repository.update_password(
                    user_id,
                    self.password_service.hash_password(new_password),
                    changed_at=self.clock(),
                )
                await repository.rotate_security_stamp(user_id)
                await repository.revoke_other_user_tokens(user_id, resolved_keep_id)
                changed = True

        if unknown_client:
            raise AuthBadRequestException(
                'This request does not identify a known session of the account, '
                'so the password was not changed. Send the same User-Agent and '
                'X-Device-Id headers used to sign in.'
            )
        if not changed:
            raise InvalidOtpException()

    async def reset(self, email: str, candidate: str, new_password: str) -> None:
        """Consume the code and store the new password.

        Raises :class:`InvalidOtpException` for every refusal. The refusal is
        raised after the unit of work commits so a spent attempt, or the row an
        expired or exhausted code leaves behind, is still recorded.
        """
        if self.password_policy is not None:
            self.password_policy.validate(new_password)
        key = normalize_email(email)
        changed = False
        async with self.uow:
            if await self._consume(key, candidate):
                changed = await self._store_password(key, new_password)

        if not changed:
            raise InvalidOtpException()

    async def reset_with_link(self, token: str, new_password: str) -> None:
        """Redeem the mailed link's token and store the new password.

        Single use and sharing the code's expiry: redeeming deletes the row, so
        the typed code dies with it, and the reverse.
        """
        if self.password_policy is not None:
            self.password_policy.validate(new_password)
        changed = False
        async with self.uow:
            email = await redeem_link_token(
                self.uow.password_reset, token, clock=self.clock
            )
            if email is not None:
                changed = await self._store_password(email, new_password)

        if not changed:
            raise InvalidOtpException()

    async def purge_expired(self) -> int:
        # A database that has not been migrated yet has no table to sweep, and
        # that is not a reason to refuse to boot.
        async with self.uow:
            try:
                return await self.uow.password_reset.purge_expired()
            except StorageNotReadyError:
                return 0

    async def _send_code(self, key: str, recipient: str) -> None:
        async with self.uow:
            code, link_token = await issue_challenge(
                self.uow.password_reset,
                key,
                self.reset_lifetime,
                clock=self.clock,
            )

        templates = self.templates or EmailTemplates.default()
        await self.email_provider.send_email(
            recipient=recipient,
            subject=templates.password_reset_subject,
            body=templates.render_password_reset(
                code,
                app_name=self.app_name,
                link=link_with_token(self.reset_url, link_token),
                minutes=max(1, int(self.reset_lifetime.total_seconds() // 60)),
            ),
        )

    async def _store_password(self, email: str, new_password: str) -> bool:
        user = await self.uow.auth.find_by_email(email)
        if user is None or user.id is None or not user.is_active:
            return False
        await self.uow.auth.update_password(
            user.id,
            self.password_service.hash_password(new_password),
            changed_at=self.clock(),
        )
        await self._end_sessions(user.id)
        return True

    async def _end_sessions(self, user_id: UUID) -> None:
        await self.uow.auth.rotate_security_stamp(user_id)
        await self.uow.auth.revoke_all_user_tokens(user_id)

    async def _consume(self, key: str, candidate: str) -> bool:
        return await consume_code(
            self.uow.password_reset, key, candidate, clock=self.clock
        )
