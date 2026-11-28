"""Native-app SSO: a one-time exchange code bound to a PKCE verifier."""

import base64
import hashlib
from datetime import UTC, datetime, timedelta

import pytest
from support import FakeRegistry, jwt_manager

from volve_auth.application.native_oauth import (
    challenge_for,
    hash_exchange_code,
    is_valid_challenge,
    redirect_allowed,
    verifier_matches,
)
from volve_auth.application.oauth_flow import (
    decode_state,
    encode_state,
    new_state,
)
from volve_auth.application.oauth_identity import OAuthIdentity
from volve_auth.application.request_context import RequestContext
from volve_auth.application.service import AuthService
from volve_auth.domain.exceptions import (
    AccountDisabledException,
    AuthBadRequestException,
    AuthForbiddenException,
    InvalidTokenException,
)
from volve_auth.internal.password_hasher import PasswordService
from volve_auth.testing import (
    RecordingEmailProvider,
    StaticOauthProvider,
    StubUnitOfWork,
)

CTX = RequestContext(user_agent='native-app/1.0', client_ip='203.0.113.7')
VERIFIER = 'v' * 64
CHALLENGE = challenge_for(VERIFIER)


def build(identity: OAuthIdentity | None = None):
    uow = StubUnitOfWork()
    provider = StaticOauthProvider(
        identity
        or OAuthIdentity(
            account_id='p-1', email='ada@example.com', name='Ada', email_verified=True
        ),
        provider_name='stub',
    )
    service = AuthService(
        uow=uow,
        password_service=PasswordService(),
        jwt_manager=jwt_manager(),
        email_provider=RecordingEmailProvider(),
        oauth_registry=FakeRegistry(provider),
    )
    return service, uow


# -- PKCE helpers ------------------------------------------------------------


def test_challenge_matches_the_rfc_7636_example():
    verifier = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk'
    assert challenge_for(verifier) == 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM'


def test_challenge_shape_is_checked():
    assert is_valid_challenge(CHALLENGE)
    assert not is_valid_challenge('short')
    assert not is_valid_challenge('=' * 43)


def test_a_wrong_or_malformed_verifier_does_not_match():
    assert verifier_matches(VERIFIER, CHALLENGE)
    assert not verifier_matches('w' * 64, CHALLENGE)
    assert not verifier_matches('short', challenge_for('short'))


# -- redirect allowlist ------------------------------------------------------

ALLOWED = (
    'com.example.app:/oauth',
    'https://app.example.com/cb',
    'http://127.0.0.1/cb',
)


@pytest.mark.parametrize(
    'uri',
    [
        'com.example.app:/oauth',
        'https://app.example.com/cb',
        'http://127.0.0.1:53211/cb',
        'http://127.0.0.1/cb',
    ],
)
def test_registered_redirects_are_allowed(uri):
    assert redirect_allowed(uri, ALLOWED)


@pytest.mark.parametrize(
    'uri',
    [
        '',
        'com.example.app:/other',
        'com.example.app.evil:/oauth',
        'https://app.example.com/cb/x',
        'https://app.example.com:8443/cb',
        'http://127.0.0.1:53211/other',
        'http://localhost:53211/cb',
        'http://127.0.0.1.evil.com:53211/cb',
        'https://127.0.0.1:53211/cb',
        'https://app.example.com/cb#frag',
        'http://127.0.0.1:99999999/cb',
    ],
)
def test_other_redirects_are_refused(uri):
    assert not redirect_allowed(uri, ALLOWED)


def test_nothing_is_allowed_without_a_registered_list():
    assert not redirect_allowed('com.example.app:/oauth', ())


# -- state -------------------------------------------------------------------


def test_native_fields_survive_the_state_round_trip():
    state = new_state('dev-1', 'com.example.app:/oauth', CHALLENGE)
    decoded = decode_state(encode_state(state))
    assert decoded == state and decoded.is_native


def test_a_browser_state_is_not_native():
    decoded = decode_state(encode_state(new_state('dev-1')))
    assert decoded is not None and not decoded.is_native


# -- the exchange ------------------------------------------------------------


async def start(service: AuthService) -> str:
    return await service.oauth_native_callback('stub', 'auth-code', CHALLENGE)


async def test_the_code_is_traded_for_tokens_with_the_verifier():
    service, uow = build()
    code = await start(service)
    tokens = await service.exchange_native_code(code, VERIFIER, CTX)
    assert tokens['access_token'] and tokens['refresh_token']
    user = await uow.auth.find_by_email('ada@example.com')
    assert user is not None and user.is_email_verified
    assert len(await uow.auth.list_active_sessions(user.id)) == 1


async def test_the_callback_opens_no_session_itself():
    service, uow = build()
    await start(service)
    user = await uow.auth.find_by_email('ada@example.com')
    assert await uow.auth.list_active_sessions(user.id) == []


async def test_a_code_works_once():
    service, _ = build()
    code = await start(service)
    await service.exchange_native_code(code, VERIFIER, CTX)
    with pytest.raises(InvalidTokenException):
        await service.exchange_native_code(code, VERIFIER, CTX)


async def test_a_wrong_verifier_is_refused_and_burns_the_code():
    service, uow = build()
    code = await start(service)
    rollbacks = uow.rollbacks
    with pytest.raises(InvalidTokenException):
        await service.exchange_native_code(code, 'x' * 64, CTX)
    # The refusal must not roll the spent code back into existence.
    assert uow.rollbacks == rollbacks
    with pytest.raises(InvalidTokenException):
        await service.exchange_native_code(code, VERIFIER, CTX)


async def test_an_unknown_code_is_refused():
    service, _ = build()
    with pytest.raises(InvalidTokenException):
        await service.exchange_native_code('nope', VERIFIER, CTX)


async def test_an_expired_code_is_refused():
    service, uow = build()
    code = await start(service)
    row = uow.exchange_code.rows[hash_exchange_code(code)]
    row.expires_at = datetime.now(UTC) - timedelta(seconds=1)
    with pytest.raises(InvalidTokenException):
        await service.exchange_native_code(code, VERIFIER, CTX)


async def test_only_the_hash_of_the_code_is_stored():
    service, uow = build()
    code = await start(service)
    assert code not in uow.exchange_code.rows
    assert hash_exchange_code(code) in uow.exchange_code.rows


async def test_an_account_disabled_after_the_callback_gets_no_tokens():
    service, uow = build()
    code = await start(service)
    user = await uow.auth.find_by_email('ada@example.com')
    user.is_active = False
    await uow.auth.save(user)
    with pytest.raises(InvalidTokenException):
        await service.exchange_native_code(code, VERIFIER, CTX)


async def test_a_malformed_challenge_is_refused_before_any_work():
    service, uow = build()
    with pytest.raises(AuthBadRequestException):
        await service.oauth_native_callback('stub', 'auth-code', 'not-a-challenge')
    assert await uow.auth.find_by_email('ada@example.com') is None


async def test_a_disabled_account_gets_no_code():
    service, uow = build()
    await start(service)
    user = await uow.auth.find_by_email('ada@example.com')
    user.is_active = False
    await uow.auth.save(user)
    with pytest.raises(AccountDisabledException):
        await start(service)


async def test_an_unverified_provider_email_gets_no_code():
    service, uow = build(OAuthIdentity(account_id='x', email='x@example.com'))
    with pytest.raises(AuthForbiddenException):
        await start(service)
    assert uow.exchange_code.rows == {}


def test_s256_is_plain_sha256_base64url():
    digest = hashlib.sha256(VERIFIER.encode()).digest()
    assert CHALLENGE == base64.urlsafe_b64encode(digest).rstrip(b'=').decode()
