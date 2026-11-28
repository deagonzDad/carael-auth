"""The built-in Google and GitHub providers, against a scripted HTTP client."""

from urllib.parse import parse_qs, urlparse

import pytest
from support import jwt_manager

from volve_auth.application.config import GitHubOAuthConfig, GoogleOAuthConfig
from volve_auth.application.oauth_flow import new_state
from volve_auth.application.request_context import RequestContext
from volve_auth.application.service import AuthService
from volve_auth.domain.exceptions import AuthBadRequestException, AuthForbiddenException
from volve_auth.internal.password_hasher import PasswordService
from volve_auth.sso.github import GitHubOAuthProvider
from volve_auth.sso.google import GoogleOAuthProvider
from volve_auth.sso.http import OAuthProviderError
from volve_auth.sso.registry import OauthProviderRegistry
from volve_auth.testing import RecordingEmailProvider, StubUnitOfWork

CTX = RequestContext(user_agent='pytest')
GOOGLE = GoogleOAuthConfig('g-id', 'g-secret', 'https://app.example/cb/google')
GITHUB = GitHubOAuthConfig('h-id', 'h-secret', 'https://app.example/cb/github')


class FakeHttp:
    """Answers by URL and records what was sent."""

    def __init__(self, answers):
        self.answers = answers
        self.calls = []

    async def post_form(self, url, data, headers=None):
        self.calls.append(('POST', url, data, headers))
        return self.answers[url]

    async def get_json(self, url, headers=None):
        self.calls.append(('GET', url, None, headers))
        return self.answers[url]


GOOGLE_ANSWERS = {
    'https://oauth2.googleapis.com/token': {
        'access_token': 'at',
        'expires_in': 3600,
        'id_token': 'idt',
        'scope': 'openid email profile',
        'token_type': 'Bearer',
    },
    'https://openidconnect.googleapis.com/v1/userinfo': {
        'sub': '1001',
        'email': 'ada@example.com',
        'email_verified': True,
        'name': 'Ada',
    },
}
GITHUB_ANSWERS = {
    'https://github.com/login/oauth/access_token': {
        'access_token': 'gh-at',
        'token_type': 'bearer',
    },
    'https://api.github.com/user': {'id': 42, 'login': 'octocat', 'name': None},
    'https://api.github.com/user/emails': [
        {'email': 'other@example.com', 'primary': False, 'verified': True},
        {'email': 'octo@example.com', 'primary': True, 'verified': True},
    ],
}


# -- missing credentials fail at construction -----------------------------------


def test_google_without_credentials_fails_at_startup_naming_what_is_missing():
    with pytest.raises(ValueError, match='Google OAuth is not configured') as caught:
        GoogleOAuthProvider(GoogleOAuthConfig(client_id='only-id'))
    assert 'client_secret' in str(caught.value) and 'redirect_uri' in str(caught.value)


def test_github_without_credentials_fails_at_startup():
    with pytest.raises(ValueError, match='GitHub OAuth is not configured'):
        GitHubOAuthProvider(GitHubOAuthConfig())


# -- a provider that was never registered -------------------------------------


def test_a_provider_that_is_not_registered_is_refused_by_name():
    registry = OauthProviderRegistry()
    registry.register(GoogleOAuthProvider(GOOGLE, FakeHttp(GOOGLE_ANSWERS)))
    assert registry.get('google').provider_name == 'google'
    with pytest.raises(AuthBadRequestException, match="'github' is not configured"):
        registry.get('github')


# -- Google --------------------------------------------------------------------


def test_google_consent_url_carries_the_state_and_client():
    url = GoogleOAuthProvider(GOOGLE, FakeHttp({})).begin('STATE')
    query = parse_qs(urlparse(url).query)
    assert url.startswith('https://accounts.google.com/')
    assert query['state'] == ['STATE'] and query['client_id'] == ['g-id']
    assert query['redirect_uri'] == ['https://app.example/cb/google']
    assert query['response_type'] == ['code']


async def test_google_identity_comes_from_the_verified_userinfo():
    http = FakeHttp(GOOGLE_ANSWERS)
    identity = await GoogleOAuthProvider(GOOGLE, http).complete('the-code')
    assert (identity.account_id, identity.email, identity.name) == (
        '1001',
        'ada@example.com',
        'Ada',
    )
    assert identity.email_verified is True
    assert identity.access_token == 'at' and identity.id_token == 'idt'
    assert identity.expires_in is not None and identity.expires_in > 1_700_000_000
    _, url, data, _ = http.calls[0]
    assert data['code'] == 'the-code' and data['client_secret'] == 'g-secret'
    assert http.calls[1][3] == {'Authorization': 'Bearer at'}


@pytest.mark.parametrize('claim', [False, None, 'true'])
async def test_google_email_is_unverified_unless_google_says_true(claim):
    answers = {k: dict(v) for k, v in GOOGLE_ANSWERS.items()}
    answers['https://openidconnect.googleapis.com/v1/userinfo']['email_verified'] = (
        claim
    )
    identity = await GoogleOAuthProvider(GOOGLE, FakeHttp(answers)).complete('c')
    assert identity.email_verified is False


async def test_google_without_an_access_token_is_an_error():
    answers = {**GOOGLE_ANSWERS, 'https://oauth2.googleapis.com/token': {}}
    with pytest.raises(OAuthProviderError):
        await GoogleOAuthProvider(GOOGLE, FakeHttp(answers)).complete('c')


# -- GitHub --------------------------------------------------------------------


def test_github_consent_url_carries_the_state_and_scope():
    url = GitHubOAuthProvider(GITHUB, FakeHttp({})).begin('STATE')
    query = parse_qs(urlparse(url).query)
    assert url.startswith('https://github.com/login/oauth/authorize')
    assert query['state'] == ['STATE'] and 'user:email' in query['scope'][0]


async def test_github_uses_the_primary_verified_email_not_the_profile():
    http = FakeHttp(GITHUB_ANSWERS)
    identity = await GitHubOAuthProvider(GITHUB, http).complete('the-code')
    assert identity.account_id == '42'
    assert identity.email == 'octo@example.com' and identity.email_verified is True
    assert identity.name == 'octocat'
    assert http.calls[0][3] == {'Accept': 'application/json'}


async def test_github_primary_but_unverified_email_is_marked_unverified():
    answers = {
        **GITHUB_ANSWERS,
        'https://api.github.com/user/emails': [
            {'email': 'mine@example.com', 'primary': True, 'verified': False}
        ],
    }
    identity = await GitHubOAuthProvider(GITHUB, FakeHttp(answers)).complete('c')
    assert identity.email == 'mine@example.com' and identity.email_verified is False


async def test_github_bad_code_answer_is_an_error():
    answers = {
        **GITHUB_ANSWERS,
        'https://github.com/login/oauth/access_token': {
            'error': 'bad_verification_code'
        },
    }
    with pytest.raises(OAuthProviderError):
        await GitHubOAuthProvider(GITHUB, FakeHttp(answers)).complete('c')


async def test_github_with_no_email_at_all_is_an_error():
    answers = {**GITHUB_ANSWERS, 'https://api.github.com/user/emails': []}
    with pytest.raises(OAuthProviderError):
        await GitHubOAuthProvider(GITHUB, FakeHttp(answers)).complete('c')


# -- with the service ----------------------------------------------------------


def service_with(*providers):
    registry = OauthProviderRegistry()
    for provider in providers:
        registry.register(provider)
    return AuthService(
        uow=StubUnitOfWork(),
        password_service=PasswordService(),
        jwt_manager=jwt_manager(),
        email_provider=RecordingEmailProvider(),
        oauth_registry=registry,
    )


async def test_signing_in_works_for_the_registered_provider_only():
    service = service_with(GoogleOAuthProvider(GOOGLE, FakeHttp(GOOGLE_ANSWERS)))
    tokens = await service.oauth_callback('google', 'c', CTX)
    assert tokens['access_token']
    with pytest.raises(AuthBadRequestException, match='not configured'):
        service.begin_oauth('github', new_state(None))
    with pytest.raises(AuthBadRequestException, match='not configured'):
        await service.oauth_callback('github', 'c', CTX)


async def test_an_unverified_github_email_is_refused_by_the_service():
    answers = {
        **GITHUB_ANSWERS,
        'https://api.github.com/user/emails': [
            {'email': 'mine@example.com', 'primary': True, 'verified': False}
        ],
    }
    service = service_with(GitHubOAuthProvider(GITHUB, FakeHttp(answers)))
    with pytest.raises(AuthForbiddenException):
        await service.oauth_callback('github', 'c', CTX)


# -- the stdlib HTTP client ----------------------------------------------------


async def test_the_default_client_refuses_a_non_https_url():
    from volve_auth.sso.http import UrllibHttpClient

    with pytest.raises(OAuthProviderError, match='https'):
        await UrllibHttpClient().get_json('http://idp.example/x')


async def test_the_default_client_maps_http_errors_without_leaking_the_body(
    monkeypatch,
):
    import email.message
    import io
    import urllib.error

    from volve_auth.sso.http import UrllibHttpClient

    def refuse(request, timeout):
        raise urllib.error.HTTPError(
            request.full_url,
            400,
            'Bad',
            email.message.Message(),
            io.BytesIO(b'secret-detail'),
        )

    monkeypatch.setattr('urllib.request.urlopen', refuse)
    with pytest.raises(OAuthProviderError, match='HTTP 400') as caught:
        await UrllibHttpClient().post_form('https://idp.example/token', {'a': 'b'})
    assert 'secret-detail' not in str(caught.value)
