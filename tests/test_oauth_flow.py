"""The pure helpers behind the Google redirect flow."""

from __future__ import annotations

import base64

import pytest

from volve_auth.application import oauth_flow
from volve_auth.application.oauth_flow import OAuthState


def test_every_login_gets_its_own_nonce():
    first = oauth_flow.new_state(None)
    second = oauth_flow.new_state(None)
    assert first.nonce != second.nonce
    assert len(first.nonce) >= 32


def test_a_state_survives_the_round_trip_through_the_url():
    original = OAuthState(nonce='abc123', device_id='device-9')
    assert oauth_flow.decode_state(oauth_flow.encode_state(original)) == original


def test_a_state_without_a_device_round_trips():
    original = OAuthState(nonce='abc123')
    assert oauth_flow.decode_state(oauth_flow.encode_state(original)) == original


@pytest.mark.parametrize(
    'raw',
    [
        '',
        'not base64 at all!!',
        base64.urlsafe_b64encode(b'not json').decode(),
        base64.urlsafe_b64encode(b'[1, 2]').decode(),
        base64.urlsafe_b64encode(b'{"device_id": "d"}').decode(),  # no nonce
        base64.urlsafe_b64encode(b'{"nonce": ""}').decode(),
        base64.urlsafe_b64encode(b'{"nonce": 5}').decode(),
        base64.urlsafe_b64encode(b'{"nonce": "n", "device_id": 7}').decode(),
    ],
)
def test_a_malformed_state_is_not_a_state(raw):
    assert oauth_flow.decode_state(raw) is None


def test_the_nonce_must_match_the_cookie():
    state = OAuthState(nonce='abc123')
    assert oauth_flow.nonce_matches(state, 'abc123') is True
    assert oauth_flow.nonce_matches(state, 'abc124') is False
    assert oauth_flow.nonce_matches(state, '') is False
    assert oauth_flow.nonce_matches(state, None) is False


def test_the_frontend_redirect_joins_origin_path_and_query():
    assert oauth_flow.frontend_redirect(
        'https://app.example.com/', '/auth/callback', status='success'
    ) == ('https://app.example.com/auth/callback?status=success')
    assert oauth_flow.frontend_redirect(
        'https://app.example.com', '/cb', status='error', reason='state'
    ) == ('https://app.example.com/cb?status=error&reason=state')
