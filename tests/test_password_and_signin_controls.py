import time
from datetime import timedelta
from uuid import uuid4

import pytest

from volve_auth.application.config import GoogleOAuthConfig
from volve_auth.application.dtos import UserLoginRequest
from volve_auth.application.jwt_manager import JwtConfig, JWTManager
from volve_auth.application.oauth_identity import OAuthIdentity
from volve_auth.application.password_reset_service import PasswordResetService
from volve_auth.application.request_context import RequestContext
from volve_auth.application.security_service import SecurityService
from volve_auth.application.service import AuthService
from volve_auth.domain.exceptions import (
    AccountDisabledException,
    AuthBadRequestException,
    AuthForbiddenException,
    AuthUnauthorizedException,
    EmailNotVerifiedException,
)
from volve_auth.domain.models import PasswordPolicy, User
from volve_auth.internal.password_hasher import PasswordService
from volve_auth.sso.google import GoogleOAuthProvider
from volve_auth.sso.http import IHttpClient, OAuthProviderError
from volve_auth.sso.registry import OauthProviderRegistry
from volve_auth.testing import (
    InMemoryAuthRepository,
    InMemoryPasswordResetRepository,
    RecordingEmailProvider,
    StaticOauthProvider,
    StubUnitOfWork,
)


def _uow() -> tuple[StubUnitOfWork, InMemoryAuthRepository]:
    repo = InMemoryAuthRepository()
    reset_repo = InMemoryPasswordResetRepository()
    return StubUnitOfWork(auth=repo, password_reset=reset_repo), repo


def _ctx(device_id: str = 'dev-1', user_agent: str = 'ua-1') -> RequestContext:
    return RequestContext(
        user_agent=user_agent, client_ip='127.0.0.1', device_id=device_id
    )


def _jwt_manager() -> JWTManager:
    return JWTManager(JwtConfig(secret_key='a' * 32, refresh_secret_key='b' * 32))


@pytest.mark.asyncio
async def test_password_policy_enforced_on_register_change_and_reset() -> None:
    uow, _ = _uow()
    policy = PasswordPolicy(
        min_length=10,
        require_uppercase=True,
        require_lowercase=True,
        require_digit=True,
        require_special=True,
    )
    svc = AuthService(
        uow=uow,
        password_service=PasswordService(),
        jwt_manager=_jwt_manager(),
        email_provider=RecordingEmailProvider(),
        oauth_registry=OauthProviderRegistry(),
        password_policy=policy,
    )
    reset_svc = PasswordResetService(
        uow=uow,
        email_provider=RecordingEmailProvider(),
        password_service=PasswordService(),
        password_policy=policy,
    )

    with pytest.raises(AuthBadRequestException):
        await svc.register('alice@example.com', 'weak')

    user = await svc.register('alice@example.com', 'StrongPass1!')
    assert user.id is not None

    tokens = await svc.start_session(user, _ctx())
    sid = _jwt_manager().decode_token(tokens['refresh_token'], is_refresh=True)['jti']

    with pytest.raises(AuthBadRequestException):
        await svc.change_password(
            user.id,
            'StrongPass1!',
            'NoSpecial123',
            keep_session_id=uuid4(),
        )

    await svc.change_password(
        user.id,
        'StrongPass1!',
        'BetterPass2!',
        keep_session_id=uuid4(),
    )
    assert sid is not None

    with pytest.raises(AuthBadRequestException):
        await reset_svc.reset('alice@example.com', '123456', 'short')


def test_unconstrained_login_credentials_accepts_short_and_long_passwords() -> None:
    short_req = UserLoginRequest(email='alice', password='abc')
    long_req = UserLoginRequest(email='alice@example.com', password='x' * 80)
    assert short_req.password == 'abc'
    assert len(long_req.password) == 80


@pytest.mark.asyncio
async def test_must_change_password_flag_surfaced_and_cleared_on_update() -> None:
    uow, _ = _uow()
    ps = PasswordService()
    async with uow:
        user = await uow.auth.save(
            User(
                id=uuid4(),
                email='alice@example.com',
                password=ps.hash_password('TempPass1!'),
                is_email_verified=True,
                must_change_password=True,
            )
        )
    assert user.id is not None

    svc = AuthService(
        uow=uow,
        password_service=ps,
        jwt_manager=_jwt_manager(),
        email_provider=RecordingEmailProvider(),
        oauth_registry=OauthProviderRegistry(),
    )
    tokens = await svc.login(
        UserLoginRequest(email='alice@example.com', password='TempPass1!'), _ctx()
    )
    assert tokens.get('must_change_password') is True

    await svc.change_password(
        user.id, 'TempPass1!', 'NewPass123!', user_agent='ua-1', device_id='dev-1'
    )
    async with uow:
        updated = await uow.auth.find_by_id(user.id)
    assert updated is not None
    assert updated.must_change_password is False


@pytest.mark.asyncio
async def test_keep_session_id_and_caller_session_preservation_in_change_password() -> (
    None
):
    uow, _ = _uow()
    ps = PasswordService()
    jwt_mgr = _jwt_manager()
    async with uow:
        user = await uow.auth.save(
            User(
                id=uuid4(),
                email='alice@example.com',
                password=ps.hash_password('OldPass123!'),
                is_email_verified=True,
            )
        )
    assert user.id is not None

    svc = AuthService(
        uow=uow,
        password_service=ps,
        jwt_manager=jwt_mgr,
        email_provider=RecordingEmailProvider(),
        oauth_registry=OauthProviderRegistry(),
        session_bound_access_tokens=True,
        stable_session_id=True,
        preserve_caller_session_on_password_change=True,
    )
    security = SecurityService(
        jwt_manager=jwt_mgr, uow=uow, session_bound_access_tokens=True
    )

    caller = await svc.start_session(user, _ctx('dev-1'))
    other = await svc.start_session(user, _ctx('dev-2'))
    caller_sid = jwt_mgr.decode_token(caller['access_token'])['sid']

    from uuid import UUID

    await svc.change_password(
        user.id,
        'OldPass123!',
        'NewPass123!',
        keep_session_id=UUID(caller_sid),
    )

    # Caller's access token remains valid; other device's access token is rejected.
    assert (await security.authenticate(caller['access_token'])).id == user.id
    with pytest.raises(AuthUnauthorizedException):
        await security.authenticate(other['access_token'])


@pytest.mark.asyncio
async def test_configurable_reset_lifetime() -> None:
    uow, _ = _uow()
    emails = RecordingEmailProvider()
    async with uow:
        await uow.auth.save(
            User(
                id=uuid4(),
                email='alice@example.com',
                password='hash',
                is_email_verified=True,
            )
        )
    reset_svc = PasswordResetService(
        uow=uow,
        email_provider=emails,
        password_service=PasswordService(),
        reset_lifetime=timedelta(minutes=25),
    )
    await reset_svc.request('alice@example.com')
    assert len(emails.sent) == 1
    assert '25' in emails.sent[0][2]


@pytest.mark.asyncio
async def test_identifier_lookup_and_require_verified_email_controls() -> None:
    uow, _ = _uow()
    ps = PasswordService()
    async with uow:
        user = await uow.auth.save(
            User(
                id=uuid4(),
                email='alice@example.com',
                password=ps.hash_password('Pass12345!'),
                is_email_verified=False,
            )
        )

    # Default requires verified email.
    default_svc = AuthService(
        uow=uow,
        password_service=ps,
        jwt_manager=_jwt_manager(),
        email_provider=RecordingEmailProvider(),
        oauth_registry=OauthProviderRegistry(),
    )
    with pytest.raises(EmailNotVerifiedException):
        await default_svc.login(
            UserLoginRequest(email='alice@example.com', password='Pass12345!'), _ctx()
        )

    async def lookup_by_alias(repo, identifier: str) -> User | None:
        if identifier == 'alice_handle':
            return await repo.find_by_email('alice@example.com')
        return await repo.find_by_email(identifier)

    custom_svc = AuthService(
        uow=uow,
        password_service=ps,
        jwt_manager=_jwt_manager(),
        email_provider=RecordingEmailProvider(),
        oauth_registry=OauthProviderRegistry(),
        identifier_lookup=lookup_by_alias,
        require_verified_email=False,
    )
    tokens = await custom_svc.login(
        UserLoginRequest(email='alice_handle', password='Pass12345!'), _ctx()
    )
    assert tokens['access_token']
    assert user.id is not None


@pytest.mark.asyncio
async def test_oauth_provisioning_and_unverified_password_controls() -> None:
    uow, _ = _uow()
    ps = PasswordService()
    registry = OauthProviderRegistry()
    registry.register(
        StaticOauthProvider(
            provider_name='google',
            identity=OAuthIdentity(
                account_id='g-123',
                email='unknown@example.com',
                email_verified=True,
            ),
        )
    )

    no_prov_svc = AuthService(
        uow=uow,
        password_service=ps,
        jwt_manager=_jwt_manager(),
        email_provider=RecordingEmailProvider(),
        oauth_registry=registry,
        provision_unknown_identities=False,
    )
    with pytest.raises(AuthForbiddenException):
        await no_prov_svc.oauth_callback('google', 'auth-code', _ctx())

    # Unverified local account linked with clear_unverified_password_on_link=False
    async with uow:
        existing = await uow.auth.save(
            User(
                id=uuid4(),
                email='existing@example.com',
                password=ps.hash_password('KeepMe123!'),
                is_email_verified=False,
            )
        )
    registry.register(
        StaticOauthProvider(
            provider_name='google',
            identity=OAuthIdentity(
                account_id='g-456',
                email='existing@example.com',
                email_verified=True,
            ),
        )
    )
    keep_pw_svc = AuthService(
        uow=uow,
        password_service=ps,
        jwt_manager=_jwt_manager(),
        email_provider=RecordingEmailProvider(),
        oauth_registry=registry,
        clear_unverified_password_on_link=False,
    )
    await keep_pw_svc.oauth_callback('google', 'auth-code', _ctx())
    async with uow:
        assert existing.id is not None
        reloaded = await uow.auth.find_by_id(existing.id)
    assert reloaded is not None
    assert reloaded.password != ''
    assert reloaded.is_email_verified is True


class _StubHttp(IHttpClient):
    def __init__(self, payload: dict[str, object]) -> None:
        self.payload = payload

    async def post_form(
        self, url: str, data: dict[str, str], headers: dict[str, str] | None = None
    ) -> dict[str, object]:
        return {}

    async def get_json(
        self, url: str, headers: dict[str, str] | None = None
    ) -> dict[str, object]:
        return self.payload


@pytest.mark.asyncio
async def test_google_verify_id_token_and_account_disabled_code_stability() -> None:
    cfg = GoogleOAuthConfig(
        client_id='client-123',
        client_secret='secret-123',
        redirect_uri='https://app.example.com/cb',
    )
    future_exp = str(int(time.time()) + 300)
    provider = GoogleOAuthProvider(
        cfg,
        http=_StubHttp(
            {
                'aud': 'client-123',
                'iss': 'https://accounts.google.com',
                'exp': future_exp,
                'sub': 'sub-999',
                'email': 'ada@example.com',
                'email_verified': 'true',
                'name': 'Ada',
            }
        ),
    )
    identity = await provider.verify_id_token('id.jwt.token')
    assert identity.account_id == 'sub-999'
    assert identity.email == 'ada@example.com'
    assert identity.email_verified is True

    bad_aud = GoogleOAuthProvider(
        cfg, http=_StubHttp({'aud': 'wrong', 'sub': '1', 'email': 'a@b.com'})
    )
    with pytest.raises(OAuthProviderError):
        await bad_aud.verify_id_token('id.jwt.token')

    # LIB-20: AccountDisabledException.code stability
    exc = AccountDisabledException()
    assert AccountDisabledException.code == 'account_disabled'
    assert exc.code == 'account_disabled'
    assert exc.details == {'code': 'ACCOUNT_DISABLED'}
