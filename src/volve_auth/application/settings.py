"""One object that holds all of the package's configuration.

Build it from plain values, however your application obtains them (environment
variables, a secrets manager, a config file, constants)::

    settings = AuthSettings(
        jwt=JwtConfig(secret_key=secret, refresh_secret_key=refresh_secret),
        auth=AuthConfig(cookie_secure=True, frontend_url='https://app.example.com'),
        password=PasswordHashConfig(time_cost=4),
    )
    auth = AuthService(..., password_service=settings.password_service(),
                       jwt_manager=settings.jwt_manager())

The package reads no environment variable and no file on its own.
"""

from dataclasses import dataclass, field

from volve_auth.application.config import AuthConfig
from volve_auth.application.jwt_manager import JwtConfig, JWTManager
from volve_auth.internal.password_hasher import PasswordHashConfig, PasswordService


@dataclass(frozen=True, slots=True)
class AuthSettings:
    """Every setting in one place: web and email (``auth``), tokens (``jwt``) and
    password hashing (``password``). Only the two JWT secrets are required; every
    other field has a default you can override."""

    jwt: JwtConfig
    auth: AuthConfig = field(default_factory=AuthConfig)
    password: PasswordHashConfig = field(default_factory=PasswordHashConfig)

    def jwt_manager(self) -> JWTManager:
        return JWTManager(self.jwt)

    def password_service(self) -> PasswordService:
        return PasswordService.from_config(self.password)
