from dataclasses import dataclass, field

from volve_auth.application.ports import (
    IOauthProvider,
    IOauthProviderRegistry,
)
from volve_auth.domain.exceptions import AuthBadRequestException
from volve_auth.domain.models import ProviderName


@dataclass
class OauthProviderRegistry(IOauthProviderRegistry):
    """In-memory OAuth provider registry.

    Each provider is registered at startup time via ``register``. The registry
    exposes ``get(provider)`` and ``list_providers()`` so the auth layer can
    branch on provider without leaking transport details into the domain.
    """

    _providers: dict[ProviderName, IOauthProvider] = field(default_factory=dict)

    def register(self, provider: IOauthProvider) -> None:
        self._providers[provider.provider_name] = provider

    def get(self, provider: ProviderName) -> IOauthProvider:
        try:
            return self._providers[provider]
        except KeyError as e:
            raise AuthBadRequestException(
                f"OAuth provider '{provider}' is not configured"
            ) from e

    def list_providers(self) -> list[ProviderName]:
        return list(self._providers.keys())
