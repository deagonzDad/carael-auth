from types import TracebackType
from typing import Protocol


class UnitOfWorkScope(Protocol):
    """The part of a host's unit of work the auth services depend on.

    A service opens the scope with ``async with`` and reaches its repositories
    through it, so the transaction and the repositories it reads are the same
    object.
    """

    async def __aenter__(self) -> 'UnitOfWorkScope': ...

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None: ...

    async def commit(self) -> None: ...

    async def rollback(self) -> None: ...
