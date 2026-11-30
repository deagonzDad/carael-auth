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
TOKENINFO_URL = 'https://oauth2.googleapis.com/tokeninfo'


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
            hosted_domain=info.get('hd'),
            access_token=access_token,
            refresh_token=token.get('refresh_token'),
            id_token=token.get('id_token'),
            token_type=token.get('token_type'),
            scope=token.get('scope'),
            expires_in=int(time.time()) + int(lifetime) if lifetime else None,
        )

    async def verify_id_token(self, id_token: str) -> OAuthIdentity:
        """Verify a Google OIDC ID token via Google's tokeninfo endpoint."""
        if not id_token or not id_token.strip():
            raise OAuthProviderError('Google ID token is empty')
        query = urlencode({'id_token': id_token})
        info = await self._http.get_json(f'{TOKENINFO_URL}?{query}', {})
        if not isinstance(info, dict):
            raise OAuthProviderError('Google tokeninfo returned invalid response')
        if info.get('aud') != self._id:
            raise OAuthProviderError('Google ID token audience mismatch')
        iss = info.get('iss')
        if iss is not None and iss not in {
            'accounts.google.com',
            'https://accounts.google.com',
        }:
            raise OAuthProviderError('Google ID token issuer mismatch')
        exp = info.get('exp')
        if exp is not None and int(exp) <= int(time.time()):
            raise OAuthProviderError('Google ID token expired')
        sub = info.get('sub')
        email = info.get('email')
        if not sub or not email:
            raise OAuthProviderError('Google ID token missing account id or email')
        verified = info.get('email_verified') in (True, 'true', 'True')
        return OAuthIdentity(
            account_id=str(sub),
            email=str(email),
            name=info.get('name'),
            email_verified=verified,
            hosted_domain=info.get('hd'),
            id_token=id_token,
        )
