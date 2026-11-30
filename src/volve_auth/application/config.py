from dataclasses import dataclass
from typing import Literal


@dataclass(frozen=True, slots=True)
class GoogleOAuthConfig:
    client_id: str | None = None
    client_secret: str | None = None
    redirect_uri: str | None = None


@dataclass(frozen=True, slots=True)
class GitHubOAuthConfig:
    client_id: str | None = None
    client_secret: str | None = None
    redirect_uri: str | None = None


@dataclass(frozen=True, slots=True)
class FacebookOAuthConfig:
    client_id: str | None = None
    client_secret: str | None = None
    redirect_uri: str | None = None


@dataclass(frozen=True, slots=True)
class AuthConfig:
    """Everything the auth module reads from its host, resolved up front."""

    cookie_secure: bool = True
    cookie_samesite: Literal['lax', 'strict', 'none'] = 'lax'
    cookie_name: str = 'refresh_token'
    cookie_path: str = '/'

    google: GoogleOAuthConfig = GoogleOAuthConfig()
    github: GitHubOAuthConfig = GitHubOAuthConfig()
    facebook: FacebookOAuthConfig = FacebookOAuthConfig()
    frontend_url: str | None = None
    oauth_frontend_path: str = '/auth/callback'
    #: Redirect URIs native apps may use for SSO. Empty means native SSO is
    #: off. Matched exactly, except that a loopback ``http://127.0.0.1/path``
    #: accepts any port.
    native_redirect_uris: tuple[str, ...] = ()

    email_provider: Literal['resend', 'smtp'] = 'resend'
    email_dry_run: bool = True
    email_sender: str | None = None
    email_address: str | None = None
    email_from: str | None = None
    email_from_name: str | None = None
    email_verify_url: str | None = None
    password_reset_url: str | None = None
    resend_api_key: str | None = None
    smtp_host: str | None = None
    smtp_port: int | None = None
    smtp_user: str | None = None
    smtp_password: str | None = None
