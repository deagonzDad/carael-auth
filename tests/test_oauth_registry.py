from unittest.mock import AsyncMock

import pytest

from volve_auth.application.ports import IOauthProvider
from volve_auth.domain.exceptions import AuthBadRequestException
from volve_auth.domain.models import OAuthProviderName
from volve_auth.sso.registry import (
    OauthProviderRegistry,
)


def _make_provider(name: OAuthProviderName) -> IOauthProvider:
    provider = AsyncMock(spec=IOauthProvider)
    provider.provider_name = name
    return provider


def test_registry_lists_registered_providers():
    registry = OauthProviderRegistry()
    registry.register(_make_provider(OAuthProviderName.GOOGLE))

    assert registry.list_providers() == [OAuthProviderName.GOOGLE]


def test_registry_get_returns_registered_provider():
    registry = OauthProviderRegistry()
    google = _make_provider(OAuthProviderName.GOOGLE)
    registry.register(google)

    assert registry.get(OAuthProviderName.GOOGLE) is google


def test_registry_get_raises_for_missing_provider():
    registry = OauthProviderRegistry()

    with pytest.raises(AuthBadRequestException):
        registry.get(OAuthProviderName.GOOGLE)


def test_registry_register_replaces_existing_provider():
    registry = OauthProviderRegistry()
    first = _make_provider(OAuthProviderName.GOOGLE)
    second = _make_provider(OAuthProviderName.GOOGLE)
    registry.register(first)
    registry.register(second)

    assert registry.get(OAuthProviderName.GOOGLE) is second
