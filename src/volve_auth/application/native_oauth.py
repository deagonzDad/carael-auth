"""Helpers for signing in a native app (mobile, desktop) through SSO.

The app opens the system browser at your ``/oauth/<provider>/start`` with a
PKCE ``code_challenge`` and the ``redirect_uri`` it listens on. After the
provider login, the callback redirects to that URI with a short-lived
one-time ``code`` instead of tokens. The app then posts the code and its
``code_verifier`` to ``/oauth/exchange`` and receives the tokens in the response
body. Without the verifier the code is worthless, so another app that
intercepts the redirect gets nothing.
"""

import base64
import hashlib
import hmac
import re
import secrets
from datetime import timedelta
from urllib.parse import urlsplit

EXCHANGE_CODE_TTL = timedelta(seconds=60)

_CHALLENGE = re.compile(r'^[A-Za-z0-9_-]{43}$')
_VERIFIER = re.compile(r'^[A-Za-z0-9._~-]{43,128}$')
_LOOPBACK_HOSTS = {'127.0.0.1', '::1'}


def is_valid_challenge(challenge: str) -> bool:
    """A base64url SHA-256 digest without padding: exactly 43 characters."""
    return bool(_CHALLENGE.fullmatch(challenge))


def challenge_for(verifier: str) -> str:
    """The S256 challenge a client derives from its ``code_verifier``."""
    digest = hashlib.sha256(verifier.encode('ascii')).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b'=').decode('ascii')


def verifier_matches(verifier: str, challenge: str) -> bool:
    if not _VERIFIER.fullmatch(verifier):
        return False
    return hmac.compare_digest(challenge_for(verifier), challenge)


def new_exchange_code() -> str:
    return secrets.token_urlsafe(32)


def hash_exchange_code(code: str) -> str:
    return hashlib.sha256(code.encode()).hexdigest()


def redirect_allowed(uri: str, allowed: tuple[str, ...]) -> bool:
    """Whether ``uri`` is one the host registered for native sign-in.

    Matching is exact, so a registered ``com.example.app:/callback`` never
    admits a look-alike. The one exception is a loopback IP literal
    (``http://127.0.0.1/cb``, ``http://[::1]/cb``): desktop apps listen on a
    random free port, so any port is accepted when the rest matches.
    """
    if not uri or '#' in uri:
        return False
    if uri in allowed:
        return True
    try:
        target = urlsplit(uri)
        target_port = target.port
    except ValueError:
        return False
    if target.scheme != 'http' or target.hostname not in _LOOPBACK_HOSTS:
        return False
    for entry in allowed:
        try:
            registered = urlsplit(entry)
            registered_port = registered.port
        except ValueError:
            continue
        if (
            registered.scheme == 'http'
            and registered_port is None
            and registered.hostname == target.hostname
            and registered.path == target.path
            and registered.query == target.query
            and target_port is not None
        ):
            return True
    return False
