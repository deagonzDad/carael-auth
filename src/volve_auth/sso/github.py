import time
from typing import Any
from urllib.parse import urlencode

from volve_auth.application.config import GitHubOAuthConfig
from volve_auth.application.oauth_identity import OAuthIdentity
from volve_auth.application.ports import IOauthProvider
from volve_auth.sso._credentials import require_credentials
from volve_auth.sso.http import IHttpClient, OAuthProviderError, UrllibHttpClient

AUTHORIZE_URL = 'https://github.com/login/oauth/authorize'
TOKEN_URL = 'https://github.com/login/oauth/access_token'
USER_URL = 'https://api.github.com/user'
EMAILS_URL = 'https://api.github.com/user/emails'


class GitHubOAuthProvider(IOauthProvider):
    """Sign in with GitHub (OAuth app, authorization-code flow).

    Built from ``AuthConfig.github``. Raises ``ValueError`` at construction if
    ``client_id``, ``client_secret`` or ``redirect_uri`` is missing.

    GitHub's profile email is not proof of ownership, so the address comes from
    ``/user/emails`` and only a **primary and verified** one counts as verified.
    Without one, the identity is returned unverified and ``AuthService`` refuses
    a first sign-in with it.
    """

    provider_name = 'github'

    def __init__(
        self,
        config: GitHubOAuthConfig,
        http: IHttpClient | None = None,
        scope: str = 'read:user user:email',
    ) -> None:
        self._id, self._secret, self._redirect = require_credentials('GitHub', config)
        self._http = http or UrllibHttpClient()
        self._scope = scope

    def begin(self, state: str) -> str:
        query = urlencode(
            {
                'client_id': self._id,
                'redirect_uri': self._redirect,
                'scope': self._scope,
                'state': state,
            }
        )
        return f'{AUTHORIZE_URL}?{query}'

    async def complete(self, code: str) -> OAuthIdentity:
        token = await self._http.post_form(
            TOKEN_URL,
            {
                'code': code,
                'client_id': self._id,
                'client_secret': self._secret,
                'redirect_uri': self._redirect,
            },
            {'Accept': 'application/json'},
        )
        access_token = token.get('access_token') if isinstance(token, dict) else None
        if not access_token:
            # GitHub answers 200 with {"error": ...} for a bad or reused code.
            raise OAuthProviderError('GitHub returned no access token')
        headers = {
            'Authorization': f'Bearer {access_token}',
            'Accept': 'application/vnd.github+json',
            'User-Agent': 'volve-auth',
        }
        user = await self._http.get_json(USER_URL, headers)
        emails = await self._http.get_json(EMAILS_URL, headers)
        if not isinstance(user, dict) or user.get('id') is None:
            raise OAuthProviderError('GitHub returned no account id')
        email, verified = _pick_email(emails)
        if not email:
            raise OAuthProviderError('GitHub returned no email address')
        return OAuthIdentity(
            account_id=str(user['id']),
            email=email,
            name=user.get('name') or user.get('login'),
            email_verified=verified,
            access_token=access_token,
            token_type=token.get('token_type'),
            scope=token.get('scope'),
            expires_in=(
                int(time.time()) + int(token['expires_in'])
                if token.get('expires_in')
                else None
            ),
        )


def _pick_email(emails: Any) -> tuple[str | None, bool]:
    """The primary verified address, else the primary one, marked unverified."""
    rows = (
        [row for row in emails if isinstance(row, dict)]
        if isinstance(emails, list)
        else []
    )
    for row in rows:
        if row.get('primary') and row.get('verified') and row.get('email'):
            return str(row['email']), True
    for row in rows:
        if row.get('primary') and row.get('email'):
            return str(row['email']), False
    return None, False
