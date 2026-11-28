import hashlib
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class RequestContext:
    """The client behind a request, already resolved by the host."""

    user_agent: str
    client_ip: str | None = None
    device_id: str | None = None

    @property
    def ip(self) -> str | None:
        return (self.client_ip or '').strip() or None

    @property
    def fingerprint(self) -> str:
        raw = self.user_agent
        if self.device_id:
            raw += f'-{self.device_id}'
        return hashlib.sha256(raw.encode()).hexdigest()
