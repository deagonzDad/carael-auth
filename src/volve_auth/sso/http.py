"""The small HTTP surface the built-in OAuth providers need.

``UrllibHttpClient`` uses only the standard library, so the package gains no
dependency. Pass your own :class:`IHttpClient` (httpx, aiohttp, a proxy-aware
client) to a provider if you need different behavior.
"""

import asyncio
import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Protocol


class OAuthProviderError(Exception):
    """A provider refused a request or answered with something unusable.

    Deliberately not an ``AuthException``: its message is for your logs, and the
    example routes turn any such error into a generic 400 for the client.
    """


class IHttpClient(Protocol):
    async def post_form(
        self, url: str, data: dict[str, str], headers: dict[str, str] | None = None
    ) -> Any:
        """POST form fields and return the decoded JSON answer."""
        ...

    async def get_json(self, url: str, headers: dict[str, str] | None = None) -> Any:
        """GET and return the decoded JSON answer."""
        ...


MAX_RESPONSE_BYTES = 1_048_576


class UrllibHttpClient:
    """Blocking ``urllib`` calls run on a worker thread, with a timeout."""

    def __init__(
        self, timeout: float = 10.0, max_response_bytes: int = MAX_RESPONSE_BYTES
    ) -> None:
        self.timeout = timeout
        self.max_response_bytes = max_response_bytes

    async def post_form(
        self, url: str, data: dict[str, str], headers: dict[str, str] | None = None
    ) -> Any:
        body = urllib.parse.urlencode(data).encode()
        merged = {
            'Content-Type': 'application/x-www-form-urlencoded',
            **(headers or {}),
        }
        return await asyncio.to_thread(self._send, url, body, merged)

    async def get_json(self, url: str, headers: dict[str, str] | None = None) -> Any:
        return await asyncio.to_thread(self._send, url, None, headers or {})

    def _send(self, url: str, body: bytes | None, headers: dict[str, str]) -> Any:
        if not url.startswith('https://'):
            raise OAuthProviderError('Provider requests must use https')
        request = urllib.request.Request(url, data=body, headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                raw = response.read(self.max_response_bytes + 1)
                if len(raw) > self.max_response_bytes:
                    raise OAuthProviderError(f'{url} response exceeded size limit')
                return json.loads(raw)
        except urllib.error.HTTPError as error:
            raise OAuthProviderError(f'{url} answered HTTP {error.code}') from None
        except (urllib.error.URLError, TimeoutError, ValueError) as error:
            raise OAuthProviderError(f'{url} failed: {error}') from None
