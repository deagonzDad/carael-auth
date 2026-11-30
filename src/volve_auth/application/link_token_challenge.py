"""The code-and-link challenge that email verification and password reset share.

Both flows issue one live code per address, mail it with a single-use link
token, and check it against an attempt budget. The rules live here once so
the two services cannot drift on what a valid challenge is.
"""

import secrets
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Protocol
from urllib.parse import urlencode

from volve_auth.application.otp_service import (
    OTP_MAX_ATTEMPTS,
    OTP_REISSUE_COOLDOWN,
    _as_utc,
    _generate_code,
    _hash,
    _matches,
    _seconds_left,
)
from volve_auth.domain.exceptions import OtpTooFrequentException
from volve_auth.domain.models import EmailOtp

#: Entropy of the mailed link token. Unlike the typed code it is never
#: guessable, so the link needs no attempt budget.
LINK_TOKEN_BYTES = 32


class LinkTokenRepository(Protocol):
    """What the challenge needs of the table behind it: verification or reset."""

    async def find_by_email(self, email: str) -> EmailOtp | None: ...

    async def find_by_link_token_hash(self, token_hash: str) -> EmailOtp | None: ...

    async def issue(self, otp: EmailOtp) -> EmailOtp: ...

    async def increment_attempts(self, email: str) -> int | None: ...

    async def delete_by_email(self, email: str) -> bool: ...


def _utc_now() -> datetime:
    return datetime.now(UTC)


async def issue_challenge(
    repository: LinkTokenRepository,
    key: str,
    lifetime: timedelta,
    *,
    clock: Callable[[], datetime] = _utc_now,
) -> tuple[str, str]:
    """Store a fresh challenge for ``key``; return the plaintext code and link token.

    Raises :class:`OtpTooFrequentException` inside the cooldown. The plaintext
    leaves the caller only inside the email.
    """
    now = clock()
    existing = await repository.find_by_email(key)
    if existing is not None and now - _as_utc(existing.created_at) < (
        OTP_REISSUE_COOLDOWN
    ):
        raise OtpTooFrequentException(
            'A code was recently sent to this email address',
            retry_after=_seconds_left(existing.created_at, now),
        )
    code = _generate_code()
    link_token = secrets.token_urlsafe(LINK_TOKEN_BYTES)
    await repository.issue(
        EmailOtp(
            email=key,
            code_hash=_hash(code),
            link_token_hash=_hash(link_token),
            expires_at=now + lifetime,
            created_at=now,
        )
    )
    return code, link_token


async def consume_code(
    repository: LinkTokenRepository,
    key: str,
    candidate: str,
    *,
    clock: Callable[[], datetime] = _utc_now,
) -> bool:
    """Spend the typed code for ``key``; true only for the right, live one."""
    existing = await repository.find_by_email(key)
    if existing is None:
        return False

    if clock() >= _as_utc(existing.expires_at):
        await repository.delete_by_email(key)
        return False

    if existing.attempts >= OTP_MAX_ATTEMPTS:
        await repository.delete_by_email(key)
        return False

    # Reserve the attempt before comparing, so parallel guesses each spend one
    # and the budget holds even when requests overlap.
    spent = await repository.increment_attempts(key)
    if spent is not None and spent > OTP_MAX_ATTEMPTS:
        await repository.delete_by_email(key)
        return False

    if not _matches(existing.code_hash, candidate):
        if spent is not None and spent >= OTP_MAX_ATTEMPTS:
            await repository.delete_by_email(key)
        return False

    await repository.delete_by_email(key)
    return True


async def redeem_link_token(
    repository: LinkTokenRepository,
    token: str,
    *,
    clock: Callable[[], datetime] = _utc_now,
) -> str | None:
    """The address a live link token belongs to, or None.

    Single use and sharing the code's expiry: redeeming deletes the row, so the
    typed code dies with it, and the reverse.
    """
    existing = await repository.find_by_link_token_hash(_hash(token))
    if existing is None:
        return None
    await repository.delete_by_email(existing.email)
    if clock() < _as_utc(existing.expires_at):
        return existing.email
    return None


def link_with_token(base_url: str | None, link_token: str) -> str | None:
    if not base_url:
        return None
    return f'{base_url}?{urlencode({"token": link_token})}'
