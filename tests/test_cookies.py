"""Cookie policy as data: what to set, with which flags, and what to clear."""

from __future__ import annotations

from volve_auth.application.config import AuthConfig
from volve_auth.application.cookies import (
    clear_oauth_state_cookie,
    clear_refresh_cookie,
    oauth_state_cookie,
    refresh_cookie,
)


def test_the_refresh_cookie_follows_the_configured_flags() -> None:
    config = AuthConfig(cookie_secure=False, cookie_samesite='none')

    spec = refresh_cookie(config, 'tok', 600)

    assert (spec.key, spec.value, spec.max_age) == ('refresh_token', 'tok', 600)
    assert spec.httponly is True
    assert spec.secure is False
    assert spec.samesite == 'none'
    assert spec.is_deletion is False


def test_clearing_the_refresh_cookie_keeps_the_flags_the_browser_matched_on() -> None:
    spec = clear_refresh_cookie(AuthConfig(cookie_secure=True, cookie_samesite='none'))

    assert spec.is_deletion is True
    assert (spec.httponly, spec.secure, spec.samesite) == (True, True, 'none')


def test_the_oauth_state_cookie_is_always_lax_and_short_lived() -> None:
    spec = oauth_state_cookie(AuthConfig(cookie_samesite='none'), 'nonce')

    assert spec.value == 'nonce'
    assert spec.samesite == 'lax'
    assert spec.httponly is True
    assert spec.max_age == 600


def test_clearing_the_oauth_state_names_only_the_cookie() -> None:
    spec = clear_oauth_state_cookie()

    assert spec.key == 'oauth_state'
    assert spec.is_deletion is True
