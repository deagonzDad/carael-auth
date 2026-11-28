from dataclasses import dataclass, field
from functools import lru_cache

import argon2
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError


@dataclass(frozen=True, slots=True)
class PasswordHashConfig:
    """Argon2 cost settings. Defaults are argon2-cffi's own, so they follow its
    recommendations; raise them as hardware allows.

    A stored hash carries the settings it was made with, so changing these never
    breaks existing passwords: they keep verifying and are upgraded to the new
    settings the next time their owner signs in.
    """

    time_cost: int = argon2.DEFAULT_TIME_COST
    memory_cost: int = argon2.DEFAULT_MEMORY_COST
    parallelism: int = argon2.DEFAULT_PARALLELISM
    hash_len: int = argon2.DEFAULT_HASH_LENGTH
    salt_len: int = argon2.DEFAULT_RANDOM_SALT_LENGTH

    def __post_init__(self) -> None:
        for name in ('time_cost', 'memory_cost', 'parallelism', 'hash_len', 'salt_len'):
            if getattr(self, name) < 1:
                raise ValueError(f'{name} must be at least 1')

    def build(self) -> PasswordHasher:
        return PasswordHasher(
            time_cost=self.time_cost,
            memory_cost=self.memory_cost,
            parallelism=self.parallelism,
            hash_len=self.hash_len,
            salt_len=self.salt_len,
        )


@dataclass
class PasswordService:
    """Adapter handles and secure password hashing"""

    hasher: PasswordHasher = field(default_factory=PasswordHasher)
    _dummy_hash: str | None = field(default=None, init=False, repr=False)

    def hash_password(self, password: str) -> str:
        return self.hasher.hash(password)

    @classmethod
    def from_config(cls, config: PasswordHashConfig) -> 'PasswordService':
        return cls(hasher=config.build())

    def needs_rehash(self, hashed_password: str) -> bool:
        """Whether the stored hash predates the current argon2 parameters."""
        try:
            return self.hasher.check_needs_rehash(hashed_password)
        except InvalidHashError:
            return False

    def equalize_timing(self, plain_password: str) -> None:
        """Spend the time of one verification when there is no account to check.

        A login for an unknown address would otherwise return much faster than
        one for a real address, which reveals who is registered.
        """
        if self._dummy_hash is None:
            self._dummy_hash = self.hasher.hash('timing-equalizer')
        self.verify_password(self._dummy_hash, plain_password)

    def verify_password(self, hashed_password: str, plain_password: str) -> bool:
        try:
            return self.hasher.verify(hashed_password, plain_password)
        except (VerificationError, InvalidHashError):
            # A wrong password, or no usable hash at all: accounts created by
            # Google sign-in store an empty password, and a password login
            # against one must fail like any other wrong password.
            return False


@lru_cache
def get_password_service() -> PasswordService:
    return PasswordService()
