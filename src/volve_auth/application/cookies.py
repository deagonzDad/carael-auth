import hmac
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Literal

from volve_auth.application.config import AuthConfig
from volve_auth.application.oauth_flow import STATE_COOKIE, STATE_COOKIE_MAX_AGE
from volve_auth.domain.exceptions import AuthForbiddenException

REFRESH_COOKIE = 'refresh_token'


@dataclass(frozen=True, slots=True)
class CookieSpec:
    """A cookie a web adapter should set, or delete when ``value`` is None."""

    key: str
    value: str | None = None
    max_age: int | None = None
    httponly: bool = False
    secure: bool = False
    samesite: Literal['lax', 'strict', 'none'] = 'lax'
    path: str = '/'

    @property
    def is_deletion(self) -> bool:
        return self.value is None


def refresh_cookie(config: AuthConfig, token: str, max_age: int) -> CookieSpec:
    return CookieSpec(
        key=config.cookie_name,
        value=token,
        max_age=max_age,
        httponly=True,
        secure=config.cookie_secure,
        samesite=config.cookie_samesite,
        path=config.cookie_path,
    )


def clear_refresh_cookie(config: AuthConfig) -> CookieSpec:
    return CookieSpec(
        key=config.cookie_name,
        httponly=True,
        secure=config.cookie_secure,
        samesite=config.cookie_samesite,
        path=config.cookie_path,
    )


def oauth_state_cookie(config: AuthConfig, nonce: str) -> CookieSpec:
    # Lax is enough: the provider's return is a top-level GET navigation, which
    # Lax cookies ride on, and it keeps the nonce off cross-site subrequests.
    return CookieSpec(
        key=STATE_COOKIE,
        value=nonce,
        max_age=STATE_COOKIE_MAX_AGE,
        httponly=True,
        secure=config.cookie_secure,
        samesite='lax',
    )


def clear_oauth_state_cookie() -> CookieSpec:
    return CookieSpec(key=STATE_COOKIE)


def require_csrf_header(
    headers: Mapping[str, str],
    *,
    header_name: str = 'X-Requested-With',
    expected_value: str | None = None,
) -> None:
    """Verify a custom CSRF header is present on cookie-authenticated calls."""
    target = header_name.lower()
    value = next(
        (v for k, v in headers.items() if k.lower() == target),
        None,
    )
    if value is None or not value.strip():
        raise AuthForbiddenException(
            'Missing required CSRF header',
            details={'code': 'CSRF_HEADER_REQUIRED'},
        )
    if expected_value is not None and not hmac.compare_digest(
        value.strip(), expected_value
    ):
        raise AuthForbiddenException(
            'Invalid CSRF header',
            details={'code': 'CSRF_HEADER_INVALID'},
        )
