import time
from urllib.parse import urlencode

from volve_auth.application.config import GoogleOAuthConfig
from volve_auth.application.oauth_identity import OAuthIdentity
from volve_auth.application.ports import IOauthProvider
from volve_auth.sso._credentials import require_credentials
from volve_auth.sso.http import IHttpClient, OAuthProviderError, UrllibHttpClient

AUTHORIZE_URL = 'https://accounts.google.com/o/oauth2/v2/auth'
TOKEN_URL = 'https://oauth2.googleapis.com/token'
USERINFO_URL = 'https://openidconnect.googleapis.com/v1/userinfo'


class GoogleOAuthProvider(IOauthProvider):
    """Sign in with Google (OpenID Connect, authorization-code flow).

    Built from ``AuthConfig.google``. Raises ``ValueError`` at construction if
    ``client_id``, ``client_secret`` or ``redirect_uri`` is missing.
    ``email_verified`` comes from Google's own claim, so an address Google has
    not verified is refused by ``AuthService``.
    """

    provider_name = 'google'

    def __init__(
        self,
        config: GoogleOAuthConfig,
        http: IHttpClient | None = None,
        scope: str = 'openid email profile',
    ) -> None:
        self._id, self._secret, self._redirect = require_credentials('Google', config)
        self._http = http or UrllibHttpClient()
        self._scope = scope

    def begin(self, state: str) -> str:
        query = urlencode(
            {
                'client_id': self._id,
                'redirect_uri': self._redirect,
                'response_type': 'code',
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
                'grant_type': 'authorization_code',
            },
        )
        access_token = token.get('access_token') if isinstance(token, dict) else None
        if not access_token:
            raise OAuthProviderError('Google returned no access token')
        info = await self._http.get_json(
            USERINFO_URL, {'Authorization': f'Bearer {access_token}'}
        )
        if not isinstance(info, dict) or not info.get('sub') or not info.get('email'):
            raise OAuthProviderError('Google returned no account id or email')
        lifetime = token.get('expires_in')
        return OAuthIdentity(
            account_id=str(info['sub']),
            email=str(info['email']),
            name=info.get('name'),
            email_verified=info.get('email_verified') is True,
            access_token=access_token,
            refresh_token=token.get('refresh_token'),
            id_token=token.get('id_token'),
            token_type=token.get('token_type'),
            scope=token.get('scope'),
            expires_in=int(time.time()) + int(lifetime) if lifetime else None,
        )
