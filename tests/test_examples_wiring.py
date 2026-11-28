"""The mock wiring the examples share must keep supporting every documented flow."""

import importlib.util
import re
from pathlib import Path

import pytest

from volve_auth.application.dtos import UserLoginRequest
from volve_auth.application.oauth_flow import (
    decode_state,
    encode_state,
    new_state,
)
from volve_auth.application.request_context import RequestContext
from volve_auth.domain.exceptions import EmailNotVerifiedException

WIRING = Path(__file__).resolve().parent.parent / 'examples' / 'wiring.py'
CONTEXT = RequestContext(user_agent='pytest', client_ip='203.0.113.7')
PASSWORD = 'correct horse battery'


@pytest.fixture
def mock():
    spec = importlib.util.spec_from_file_location('example_wiring', WIRING)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.build()


def _code_from(mock, subject: str) -> str:
    html = next(body for _, subj, body in reversed(mock.outbox.sent) if subj == subject)
    match = re.search(r'>(\d{6})<', html)
    assert match is not None
    return match.group(1)


async def test_register_verify_login_refresh_logout(mock):
    await mock.auth.register('ada@example.com', PASSWORD, 'Ada')
    login = UserLoginRequest(email='ada@example.com', password=PASSWORD)

    with pytest.raises(EmailNotVerifiedException):
        await mock.auth.login(login, CONTEXT)

    await mock.email_verification.send_code('ada@example.com')
    code = _code_from(mock, 'Your verification code')
    assert 'Acme' in mock.outbox.sent[-1][2]
    await mock.email_verification.verify('ada@example.com', code)

    tokens = await mock.auth.login(login, CONTEXT)
    renewed = await mock.auth.refresh(tokens['refresh_token'], CONTEXT)
    assert renewed['access_token']
    await mock.auth.logout(renewed['refresh_token'])


async def test_password_reset_with_code(mock):
    await mock.auth.register('bo@example.com', PASSWORD)
    await mock.email_verification.send_code('bo@example.com')
    await mock.email_verification.verify(
        'bo@example.com', _code_from(mock, 'Your verification code')
    )

    await mock.password_reset.request('bo@example.com')
    code = _code_from(mock, 'Reset your password')
    await mock.password_reset.reset('bo@example.com', code, 'a-new-password-1')

    tokens = await mock.auth.login(
        UserLoginRequest(email='bo@example.com', password='a-new-password-1'),
        CONTEXT,
    )
    assert tokens['access_token']


async def test_sso_start_and_callback(mock):
    state = new_state(device_id=None)
    url = mock.auth.begin_oauth('github', state)
    assert decode_state(encode_state(state)) == state
    assert 'state=' in url

    tokens = await mock.auth.oauth_callback('github', 'demo-code', CONTEXT)
    assert tokens['access_token'] and tokens['refresh_token']
    assert mock.oauth_registry.list_providers() == ['github']
