"""The client behind a request: normalised address and stable fingerprint."""

from __future__ import annotations

from volve_auth.application.request_context import RequestContext


def test_client_ip_is_stripped_and_blank_becomes_none() -> None:
    assert RequestContext(user_agent='a', client_ip='  ').ip is None
    assert RequestContext(user_agent='a', client_ip=None).ip is None
    assert RequestContext(user_agent='a', client_ip=' 1.1.1.1 ').ip == '1.1.1.1'


def test_the_fingerprint_depends_on_agent_and_device() -> None:
    plain = RequestContext(user_agent='a').fingerprint
    assert RequestContext(user_agent='a', device_id='d').fingerprint != plain
    assert RequestContext(user_agent='b').fingerprint != plain
    assert RequestContext(user_agent='a', client_ip='1.1.1.1').fingerprint == plain
