from dataclasses import dataclass
from typing import Literal

from volve_auth.application.config import AuthConfig
from volve_auth.application.oauth_flow import STATE_COOKIE, STATE_COOKIE_MAX_AGE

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

    @property
    def is_deletion(self) -> bool:
        return self.value is None


def refresh_cookie(config: AuthConfig, token: str, max_age: int) -> CookieSpec:
    return CookieSpec(
        key=REFRESH_COOKIE,
        value=token,
        max_age=max_age,
        httponly=True,
        secure=config.cookie_secure,
        samesite=config.cookie_samesite,
    )


def clear_refresh_cookie(config: AuthConfig) -> CookieSpec:
    return CookieSpec(
        key=REFRESH_COOKIE,
        httponly=True,
        secure=config.cookie_secure,
        samesite=config.cookie_samesite,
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
