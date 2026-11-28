"""The browser half of the OAuth redirect flow.

The login route sends the browser to the provider with a ``state`` that holds
a one-time nonce, and keeps the same nonce in a short-lived cookie. The
callback only trusts a ``state`` whose nonce matches that cookie, which ties
the callback to the browser that started the login.
"""

from __future__ import annotations

import base64
import binascii
import hmac
import json
from dataclasses import dataclass
from urllib.parse import urlencode
from uuid import uuid4

STATE_COOKIE = 'oauth_state'
STATE_COOKIE_MAX_AGE = 600


@dataclass(frozen=True)
class OAuthState:
    nonce: str
    device_id: str | None = None
    #: Set only for a native app: where to send the one-time code, and the PKCE
    #: challenge the code is bound to. The callback re-checks both.
    redirect_uri: str | None = None
    code_challenge: str | None = None

    @property
    def is_native(self) -> bool:
        return self.code_challenge is not None


def new_state(
    device_id: str | None,
    redirect_uri: str | None = None,
    code_challenge: str | None = None,
) -> OAuthState:
    return OAuthState(
        nonce=uuid4().hex,
        device_id=device_id,
        redirect_uri=redirect_uri,
        code_challenge=code_challenge,
    )


def encode_state(state: OAuthState) -> str:
    payload: dict[str, str | None] = {
        'device_id': state.device_id,
        'nonce': state.nonce,
    }
    if state.is_native:
        payload['redirect_uri'] = state.redirect_uri
        payload['code_challenge'] = state.code_challenge
    return base64.urlsafe_b64encode(json.dumps(payload).encode()).decode()


def decode_state(raw: str) -> OAuthState | None:
    """The state a login produced, or None if ``raw`` is not one."""
    try:
        payload = json.loads(base64.urlsafe_b64decode(raw.encode()).decode())
        nonce = payload['nonce']
        device_id = payload.get('device_id')
        redirect_uri = payload.get('redirect_uri')
        code_challenge = payload.get('code_challenge')
    except (binascii.Error, ValueError, KeyError, TypeError, AttributeError):
        return None
    if not isinstance(nonce, str) or not nonce:
        return None
    if device_id is not None and not isinstance(device_id, str):
        return None
    for extra in (redirect_uri, code_challenge):
        if extra is not None and not isinstance(extra, str):
            return None
    return OAuthState(
        nonce=nonce,
        device_id=device_id,
        redirect_uri=redirect_uri,
        code_challenge=code_challenge,
    )


def nonce_matches(state: OAuthState, cookie_nonce: str | None) -> bool:
    if not cookie_nonce:
        return False
    return hmac.compare_digest(state.nonce.encode(), cookie_nonce.encode())


def frontend_redirect(frontend_url: str, path: str, **params: str) -> str:
    """Where the callback sends the browser once the login has finished."""
    return f'{frontend_url.rstrip("/")}{path}?{urlencode(params)}'
