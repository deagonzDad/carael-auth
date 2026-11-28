"""Regression tests for the account, token and OAuth hardening."""

import asyncio
from datetime import UTC, datetime

import jwt
import pytest
from argon2 import PasswordHasher
from support import FakeRegistry, jwt_manager

from volve_auth.application.dtos import UserLoginRequest
from volve_auth.application.jwt_manager import JwtConfig, JWTManager
from volve_auth.application.link_token_challenge import consume_code
from volve_auth.application.oauth_identity import OAuthIdentity
from volve_auth.application.otp_service import OTP_MAX_ATTEMPTS, _hash
from volve_auth.application.request_context import RequestContext
from volve_auth.application.security_service import SecurityService
from volve_auth.application.service import AuthService
from volve_auth.domain.exceptions import (
    AccountDisabledException,
    AuthForbiddenException,
    AuthUnauthorizedException,
    InvalidCredentialsException,
    InvalidTokenException,
)
from volve_auth.domain.models import EmailOtp
from volve_auth.internal.password_hasher import PasswordService
from volve_auth.testing import (
    InMemoryAuthRepository,
    InMemoryEmailOtpRepository,
    RecordingEmailProvider,
    StaticOauthProvider,
    StubUnitOfWork,
)

CTX = RequestContext(user_agent='pytest', client_ip='203.0.113.7')
PASSWORD = 'correct horse battery'
EMAIL = 'ada@example.com'


def build(
    identity: OAuthIdentity | None = None,
    *,
    uow: StubUnitOfWork | None = None,
    password_service: PasswordService | None = None,
):
    uow = uow or StubUnitOfWork()
    provider = StaticOauthProvider(
        identity
        or OAuthIdentity(
            account_id='p-1', email=EMAIL, name='Ada', email_verified=True
        ),
        provider_name='stub',
    )
    service = AuthService(
        uow=uow,
        password_service=password_service or PasswordService(),
        jwt_manager=jwt_manager(),
        email_provider=RecordingEmailProvider(),
        oauth_registry=FakeRegistry(provider),
    )
    return service, uow


async def verified_user(service: AuthService, uow: StubUnitOfWork, **changes):
    user = await service.register(EMAIL, PASSWORD)
    user.is_email_verified = True
    for name, value in changes.items():
        setattr(user, name, value)
    return await uow.auth.save(user)


def credentials() -> UserLoginRequest:
    return UserLoginRequest(email=EMAIL, password=PASSWORD)


# -- deactivated accounts ----------------------------------------------------


async def test_disabled_account_cannot_log_in():
    service, uow = build()
    await verified_user(service, uow, is_active=False)
    with pytest.raises(AccountDisabledException):
        await service.login(credentials(), CTX)


async def test_wrong_password_on_a_disabled_account_does_not_reveal_it():
    service, uow = build()
    await verified_user(service, uow, is_active=False)
    with pytest.raises(InvalidCredentialsException):
        await service.login(
            UserLoginRequest(email=EMAIL, password='not the password'), CTX
        )


async def test_disabling_an_account_stops_its_refresh_tokens():
    service, uow = build()
    user = await verified_user(service, uow)
    tokens = await service.login(credentials(), CTX)
    user.is_active = False
    await uow.auth.save(user)
    with pytest.raises(InvalidTokenException):
        await service.refresh(tokens['refresh_token'], CTX)


async def test_disabled_account_cannot_sign_in_with_sso():
    service, uow = build()
    await verified_user(service, uow, is_active=False)
    with pytest.raises(AccountDisabledException):
        await service.oauth_callback('stub', 'auth-code', CTX)


async def test_disabled_account_access_token_is_refused():
    service, uow = build()
    user = await verified_user(service, uow)
    tokens = await service.login(credentials(), CTX)
    user.is_active = False
    await uow.auth.save(user)
    security = SecurityService(jwt_manager=jwt_manager(), uow=uow)
    with pytest.raises(AuthUnauthorizedException):
        await security.authenticate(tokens['access_token'])


# -- SSO email trust ---------------------------------------------------------


async def test_unverified_provider_email_cannot_take_over_an_account():
    unverified = OAuthIdentity(account_id='evil-1', email=EMAIL, email_verified=False)
    service, uow = build(unverified)
    owner = await verified_user(service, uow)
    with pytest.raises(AuthForbiddenException):
        await service.oauth_callback('stub', 'auth-code', CTX)
    assert await uow.auth.find_account_by_provider('stub', 'evil-1') is None
    assert (await uow.auth.find_by_email(EMAIL)).id == owner.id


async def test_unverified_provider_email_cannot_create_an_account():
    unverified = OAuthIdentity(account_id='x-1', email='new@example.com')
    service, uow = build(unverified)
    with pytest.raises(AuthForbiddenException):
        await service.oauth_callback('stub', 'auth-code', CTX)
    assert await uow.auth.find_by_email('new@example.com') is None


# -- refresh-token reuse -----------------------------------------------------


async def test_replayed_refresh_token_ends_every_session_and_the_scope_commits():
    service, uow = build()
    await verified_user(service, uow)
    first = await service.login(credentials(), CTX)
    second = await service.refresh(first['refresh_token'], CTX)

    rollbacks_before = uow.rollbacks
    with pytest.raises(InvalidTokenException):
        await service.refresh(first['refresh_token'], CTX)

    # The revocation must be committed, not rolled back by the refusal.
    assert uow.rollbacks == rollbacks_before
    with pytest.raises(InvalidTokenException):
        await service.refresh(second['refresh_token'], CTX)


# -- JWT configuration -------------------------------------------------------


def test_short_or_shared_secrets_are_rejected():
    good = 'a' * 40
    with pytest.raises(ValueError, match='at least'):
        JwtConfig(secret_key='short', refresh_secret_key=good)
    with pytest.raises(ValueError, match='at least'):
        JwtConfig(secret_key=good, refresh_secret_key='short')
    with pytest.raises(ValueError, match='differ'):
        JwtConfig(secret_key=good, refresh_secret_key=good)


def test_only_hmac_algorithms_are_accepted():
    with pytest.raises(ValueError, match='algorithm'):
        JwtConfig(secret_key='a' * 40, refresh_secret_key='b' * 40, algorithm='none')


def test_token_without_expiry_is_refused():
    config = JwtConfig(secret_key='a' * 40, refresh_secret_key='b' * 40)
    manager = JWTManager(config)
    forever = jwt.encode({'sub': 'x'}, config.secret_key, algorithm='HS256')
    with pytest.raises(AuthUnauthorizedException):
        manager.decode_staff_token(forever)
    with pytest.raises(jwt.PyJWTError):
        manager.decode_token(forever)


# -- login timing ------------------------------------------------------------


async def test_unknown_address_still_spends_a_password_verification():
    service, _ = build()
    assert service.password_service._dummy_hash is None
    with pytest.raises(InvalidCredentialsException):
        await service.login(
            UserLoginRequest(email='nobody@example.com', password=PASSWORD), CTX
        )
    assert service.password_service._dummy_hash is not None


# -- one-time code attempt budget --------------------------------------------


class _RacyRepository(InMemoryEmailOtpRepository):
    """Another request spends attempts between this one's read and its guess."""

    async def increment_attempts(self, email: str) -> int | None:
        for _ in range(OTP_MAX_ATTEMPTS):
            await super().increment_attempts(email)
        return await super().increment_attempts(email)


async def test_correct_code_is_refused_once_parallel_guesses_spent_the_budget():
    from datetime import UTC, datetime, timedelta

    repository = _RacyRepository()
    now = datetime.now(UTC)
    await repository.issue(
        EmailOtp(
            email='a@example.com',
            code_hash=_hash('123456'),
            link_token_hash=_hash('link'),
            expires_at=now + timedelta(minutes=5),
            created_at=now,
        )
    )
    assert await consume_code(repository, 'a@example.com', '123456') is False
    assert await repository.find_by_email('a@example.com') is None


async def test_parallel_wrong_guesses_cannot_exceed_the_budget():
    from datetime import UTC, datetime, timedelta

    repository = InMemoryEmailOtpRepository()
    now = datetime.now(UTC)
    await repository.issue(
        EmailOtp(
            email='b@example.com',
            code_hash=_hash('123456'),
            link_token_hash=_hash('link'),
            expires_at=now + timedelta(minutes=5),
            created_at=now,
        )
    )
    results = await asyncio.gather(
        *(consume_code(repository, 'b@example.com', '000000') for _ in range(20))
    )
    assert not any(results)
    assert await consume_code(repository, 'b@example.com', '123456') is False


# -- refresh rotation race ---------------------------------------------------


class _LosesTheRace(InMemoryAuthRepository):
    """A parallel request revokes the token first, so this call reports False."""

    async def revoke_refresh_token_by_jti(self, jti):
        await super().revoke_refresh_token_by_jti(jti)
        return False


async def test_losing_the_rotation_race_is_a_replay_and_issues_nothing():
    uow = StubUnitOfWork(auth=_LosesTheRace())
    service, _ = build(uow=uow)
    user = await verified_user(service, uow)
    tokens = await service.login(credentials(), CTX)

    rollbacks_before = uow.rollbacks
    with pytest.raises(InvalidTokenException):
        await service.refresh(tokens['refresh_token'], CTX)

    assert uow.rollbacks == rollbacks_before
    assert await uow.auth.list_active_sessions(user.id) == []


async def test_rotation_issues_exactly_one_successor():
    service, uow = build()
    user = await verified_user(service, uow)
    tokens = await service.login(credentials(), CTX)

    await service.refresh(tokens['refresh_token'], CTX)
    with pytest.raises(InvalidTokenException):
        await service.refresh(tokens['refresh_token'], CTX)
    assert await uow.auth.list_active_sessions(user.id) == []


# -- password hash upgrade ---------------------------------------------------


async def test_login_upgrades_a_hash_made_with_weaker_parameters():
    weak = PasswordService(PasswordHasher(time_cost=1, memory_cost=8, parallelism=1))
    old_service, uow = build(password_service=weak)
    changed = datetime(2026, 1, 1, tzinfo=UTC)
    user = await verified_user(old_service, uow, password_changed_at=changed)
    before = (await uow.auth.find_by_email(EMAIL)).password

    current_service, _ = build(uow=uow)
    await current_service.login(credentials(), CTX)

    after = (await uow.auth.find_by_email(EMAIL)).password
    assert after != before
    assert not current_service.password_service.needs_rehash(after)
    assert current_service.password_service.verify_password(after, PASSWORD)
    assert (await uow.auth.find_by_email(EMAIL)).id == user.id
    assert (await uow.auth.find_by_email(EMAIL)).password_changed_at == changed
