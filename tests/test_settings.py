"""AuthSettings is plain dataclass construction: no variables, no files."""

import dataclasses
from typing import Any, cast

import pytest

from volve_auth.application.config import AuthConfig
from volve_auth.application.jwt_manager import JwtConfig
from volve_auth.application.settings import AuthSettings
from volve_auth.internal.password_hasher import PasswordHashConfig

JWT = JwtConfig(secret_key='a' * 40, refresh_secret_key='b' * 40)


def test_only_the_jwt_secrets_are_required():
    settings = AuthSettings(jwt=JWT)
    assert settings.auth == AuthConfig()
    assert settings.password == PasswordHashConfig()
    assert settings.auth.native_redirect_uris == ()


def test_every_part_can_be_overridden():
    settings = AuthSettings(
        jwt=JWT,
        auth=AuthConfig(cookie_secure=False, native_redirect_uris=('app:/cb',)),
        password=PasswordHashConfig(time_cost=4),
    )
    assert settings.auth.cookie_secure is False
    assert settings.auth.native_redirect_uris == ('app:/cb',)
    assert settings.password.time_cost == 4


def test_the_secrets_are_not_optional():
    with pytest.raises(TypeError):
        cast(Any, AuthSettings)()


def test_the_parts_still_validate_their_values():
    with pytest.raises(ValueError, match='at least'):
        JwtConfig(secret_key='short', refresh_secret_key='b' * 40)
    with pytest.raises(ValueError, match='at least 1'):
        PasswordHashConfig(time_cost=0)


def test_settings_are_immutable():
    with pytest.raises(dataclasses.FrozenInstanceError):
        cast(Any, AuthSettings(jwt=JWT)).jwt = JWT


def test_ready_made_collaborators_follow_the_settings():
    settings = AuthSettings(jwt=JWT, password=PasswordHashConfig(time_cost=1))
    assert settings.jwt_manager().config is JWT
    service = settings.password_service()
    assert service.hasher.time_cost == 1
    assert service.verify_password(
        service.hash_password('correct horse'), 'correct horse'
    )
