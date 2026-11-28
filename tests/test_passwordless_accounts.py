"""Accounts that only sign in with SSO have no password to compare."""

import re

import pytest
from support import FakeRegistry, jwt_manager

from volve_auth.application.dtos import UserLoginRequest
from volve_auth.application.oauth_identity import OAuthIdentity
from volve_auth.application.password_reset_service import PasswordResetService
from volve_auth.application.request_context import RequestContext
from volve_auth.application.service import AuthService
from volve_auth.domain.exceptions import (
    AuthBadRequestException,
    InvalidCredentialsException,
    InvalidOtpException,
    InvalidTokenException,
    PasswordNotSetException,
)
from volve_auth.internal.password_hasher import PasswordService
from volve_auth.testing import (
    RecordingEmailProvider,
    StaticOauthProvider,
    StubUnitOfWork,
)

EMAIL = 'octo@example.com'
PHONE = RequestContext(user_agent='phone', client_ip='203.0.113.1')
LAPTOP = RequestContext(user_agent='laptop', client_ip='203.0.113.2')
NEW_PASSWORD = 'my brand new password'


def build(**service_options):
    uow = StubUnitOfWork()
    mailbox = RecordingEmailProvider()
    passwords = PasswordService()
    provider = StaticOauthProvider(
        OAuthIdentity(account_id='gh-1', email=EMAIL, name='Octo', email_verified=True),
        provider_name='stub',
    )
    auth = AuthService(
        uow=uow,
        password_service=passwords,
        jwt_manager=jwt_manager(),
        email_provider=mailbox,
        oauth_registry=FakeRegistry(provider),
        **service_options,
    )
    reset = PasswordResetService(
        uow=uow, email_provider=mailbox, password_service=passwords
    )
    return auth, reset, uow, mailbox


def last_code(mailbox: RecordingEmailProvider) -> str:
    match = re.search(r'>(\d{6})<', mailbox.sent[-1][2])
    assert match
    return match.group(1)


async def sso_user(auth: AuthService, uow: StubUnitOfWork):
    tokens = await auth.oauth_callback('stub', 'auth-code', PHONE)
    user = await uow.auth.find_by_email(EMAIL)
    assert user is not None and user.password == ''
    return user, tokens


async def test_password_login_on_an_sso_only_account_says_so():
    auth, _, uow, _ = build()
    await sso_user(auth, uow)
    with pytest.raises(PasswordNotSetException) as refused:
        await auth.login(UserLoginRequest(email=EMAIL, password='guess guess'), PHONE)
    assert refused.value.details == {'code': 'PASSWORD_NOT_SET'}


async def test_the_answer_can_be_made_generic():
    auth, _, uow, _ = build(reveal_passwordless_accounts=False)
    await sso_user(auth, uow)
    with pytest.raises(InvalidCredentialsException):
        await auth.login(UserLoginRequest(email=EMAIL, password='guess guess'), PHONE)


async def test_an_sso_only_account_can_set_a_password_with_an_emailed_code():
    auth, reset, uow, mailbox = build()
    user, phone_tokens = await sso_user(auth, uow)
    laptop_tokens = await auth.oauth_callback('stub', 'auth-code', LAPTOP)

    await reset.request_for_account(user.id)
    assert mailbox.sent[-1][0] == EMAIL
    await reset.set_password_with_code(
        user.id, last_code(mailbox), NEW_PASSWORD, 'phone'
    )

    tokens = await auth.login(
        UserLoginRequest(email=EMAIL, password=NEW_PASSWORD), PHONE
    )
    assert tokens['access_token']
    # The caller's session survives; every other one is ended.
    assert (await auth.refresh(phone_tokens['refresh_token'], PHONE))['access_token']
    with pytest.raises(InvalidTokenException):
        await auth.refresh(laptop_tokens['refresh_token'], LAPTOP)


async def test_a_wrong_code_changes_nothing_and_spends_an_attempt():
    auth, reset, uow, mailbox = build()
    user, _ = await sso_user(auth, uow)
    await reset.request_for_account(user.id)
    real = last_code(mailbox)
    wrong = '000000' if real != '000000' else '111111'

    with pytest.raises(InvalidOtpException):
        await reset.set_password_with_code(user.id, wrong, NEW_PASSWORD, 'phone')

    assert (await uow.auth.find_by_email(EMAIL)).password == ''
    await reset.set_password_with_code(user.id, real, NEW_PASSWORD, 'phone')
    assert (await uow.auth.find_by_email(EMAIL)).password != ''


async def test_an_unknown_client_is_refused_before_the_code_is_spent():
    auth, reset, uow, mailbox = build()
    user, _ = await sso_user(auth, uow)
    await reset.request_for_account(user.id)
    code = last_code(mailbox)

    with pytest.raises(AuthBadRequestException):
        await reset.set_password_with_code(user.id, code, NEW_PASSWORD, 'stranger')
    assert (await uow.auth.find_by_email(EMAIL)).password == ''

    await reset.set_password_with_code(user.id, code, NEW_PASSWORD, 'phone')
    assert (await uow.auth.find_by_email(EMAIL)).password != ''


async def test_the_code_flow_also_replaces_an_existing_password():
    auth, reset, uow, mailbox = build()
    user = await auth.register('ada@example.com', 'old password 123')
    user.is_email_verified = True
    await uow.auth.save(user)
    await auth.login(
        UserLoginRequest(email='ada@example.com', password='old password 123'), PHONE
    )

    await reset.request_for_account(user.id)
    await reset.set_password_with_code(
        user.id, last_code(mailbox), NEW_PASSWORD, 'phone'
    )

    with pytest.raises(InvalidCredentialsException):
        await auth.login(
            UserLoginRequest(email='ada@example.com', password='old password 123'),
            PHONE,
        )
    tokens = await auth.login(
        UserLoginRequest(email='ada@example.com', password=NEW_PASSWORD), PHONE
    )
    assert tokens['access_token']
