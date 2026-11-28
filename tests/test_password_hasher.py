"""Password verification fails closed, whatever is stored."""

from __future__ import annotations

import pytest

from volve_auth.internal.password_hasher import PasswordService


def test_the_right_password_verifies():
    hasher = PasswordService()
    assert hasher.verify_password(hasher.hash_password('s3cret-pass'), 's3cret-pass')


def test_a_wrong_password_does_not():
    hasher = PasswordService()
    assert not hasher.verify_password(hasher.hash_password('s3cret-pass'), 'nope')


@pytest.mark.parametrize('stored', ['', 'not-a-hash', '$argon2id$broken'])
def test_an_account_with_no_usable_hash_never_verifies(stored):
    # Google sign-in stores an empty password; a password login on such an
    # account must be a plain failure, not an exception.
    assert PasswordService().verify_password(stored, 'anything') is False
