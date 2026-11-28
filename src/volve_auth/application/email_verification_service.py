from dataclasses import dataclass
from datetime import timedelta

from volve_auth.application.email_templates import EmailTemplates
from volve_auth.application.link_token_challenge import (
    consume_code,
    issue_challenge,
    link_with_token,
    redeem_link_token,
)
from volve_auth.application.otp_service import OTP_REISSUE_COOLDOWN
from volve_auth.application.ports import (
    AuthUnitOfWork,
    IEmailProvider,
    StorageNotReadyError,
)
from volve_auth.domain.exceptions import (
    InvalidOtpException,
    OtpTooFrequentException,
)
from volve_auth.domain.models import User

#: Longer than the SMS code: mail can arrive minutes after it is sent.
EMAIL_OTP_LIFETIME = timedelta(minutes=10)
#: What the frontend should wait before offering "resend" again.
EMAIL_OTP_COOLDOWN_SECONDS = int(OTP_REISSUE_COOLDOWN.total_seconds())


def normalize_email(email: str) -> str:
    return email.strip().lower()


@dataclass
class EmailVerificationService:
    """Issues, mails and checks the code that proves control of an address.

    Mirrors :class:`ConsumerOtpService`: only the code's SHA-256 digest is
    stored, a code expires, is single use, has a bounded attempt budget, and
    an address inside the cooldown cannot be issued another.
    """

    uow: AuthUnitOfWork
    email_provider: IEmailProvider
    app_name: str | None = None
    #: Frontend page the mailed link opens; without it the email carries the
    #: code only.
    verify_url: str | None = None
    #: Email markup and subjects; the neutral packaged default when ``None``.
    templates: EmailTemplates | None = None

    async def send_code(self, email: str) -> None:
        """Issue a fresh code for this address and mail it.

        Raises :class:`OtpTooFrequentException` inside the cooldown. The
        plaintext leaves this method only inside the email.
        """
        key = normalize_email(email)
        async with self.uow:
            code, link_token = await issue_challenge(
                self.uow.email_otp, key, EMAIL_OTP_LIFETIME
            )

        templates = self.templates or EmailTemplates.default()
        await self.email_provider.send_email(
            recipient=email,
            subject=templates.verification_subject,
            body=templates.render_verification(
                code,
                app_name=self.app_name,
                link=link_with_token(self.verify_url, link_token),
                minutes=int(EMAIL_OTP_LIFETIME.total_seconds() // 60),
            ),
        )

    async def resend(self, email: str) -> None:
        """Mail a new code to an existing, unverified account; otherwise do nothing.

        The outcome is deliberately the same for an unknown address, a verified
        one and one still inside the cooldown, so this public endpoint cannot
        be used to learn which addresses are registered.
        """
        async with self.uow:
            user = await self.uow.auth.find_by_email(email)
        if user is None or user.is_email_verified:
            return
        try:
            await self.send_code(email)
        except OtpTooFrequentException:
            return

    async def verify(self, email: str, candidate: str) -> User:
        """Consume the code and mark the account verified.

        Raises :class:`InvalidOtpException` for every refusal. The refusal is
        raised after the unit of work commits so a spent attempt, or the row
        an expired or exhausted code leaves behind, is still recorded.
        """
        key = normalize_email(email)
        user: User | None = None
        async with self.uow:
            if await self._consume(key, candidate):
                user = await self._mark_verified(email)

        if user is None:
            raise InvalidOtpException()
        return user

    async def verify_link(self, token: str) -> User:
        """Redeem the mailed link's token and mark the account verified.

        The token is single use and shares the code's expiry: redeeming it
        deletes the row, so the typed code dies with it, and the reverse.
        Raises :class:`InvalidOtpException` for an unknown, spent or expired
        token, after the unit of work commits so an expired row is still swept.
        """
        user: User | None = None
        async with self.uow:
            email = await redeem_link_token(self.uow.email_otp, token)
            if email is not None:
                user = await self._mark_verified(email)

        if user is None:
            raise InvalidOtpException()
        return user

    async def _mark_verified(self, email: str) -> User | None:
        user = await self.uow.auth.find_by_email(email)
        if user is None or user.id is None:
            return None
        await self.uow.auth.update_verification_status(user.id, True)
        user.is_email_verified = True
        return user

    async def purge_expired(self) -> int:
        # A database that has not been migrated yet has no table to sweep, and
        # that is not a reason to refuse to boot.
        async with self.uow:
            try:
                return await self.uow.email_otp.purge_expired()
            except StorageNotReadyError:
                return 0

    async def _consume(self, key: str, candidate: str) -> bool:
        return await consume_code(self.uow.email_otp, key, candidate)
