from typing import Protocol


class _Credentials(Protocol):
    @property
    def client_id(self) -> str | None: ...

    @property
    def client_secret(self) -> str | None: ...

    @property
    def redirect_uri(self) -> str | None: ...


def require_credentials(name: str, config: _Credentials) -> tuple[str, str, str]:
    """The three values every provider needs, or an error naming what is missing.

    Raised when the provider object is built, so a missing secret stops the
    application at startup instead of failing a user's first sign-in.
    """
    missing = [
        field
        for field in ('client_id', 'client_secret', 'redirect_uri')
        if not getattr(config, field)
    ]
    if missing:
        raise ValueError(
            f'{name} OAuth is not configured: missing {", ".join(missing)}'
        )
    return (
        str(config.client_id),
        str(config.client_secret),
        str(config.redirect_uri),
    )
