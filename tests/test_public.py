"""Public contract tests for Argon2-style parameter handling."""

from __future__ import annotations

import pytest

from argon2p import check_params, hash_password, parse_encoded, verify_password

PASSWORD = b"correct horse battery staple"
SALT = b"0123456789abcdef"


def test_public_roundtrip_accepts_correct_password() -> None:
    encoded = hash_password(PASSWORD, SALT, 32, 2, 1, 16)
    assert verify_password(PASSWORD, encoded) is True
    assert verify_password(b"wrong password", encoded) is False


def test_public_memory_minimum_is_relative_to_parallelism() -> None:
    with pytest.raises(ValueError):
        hash_password(PASSWORD, SALT, 32, 2, 8, 16)
    assert check_params(64, 2, 8, 16, 16) is True


def test_public_different_salts_give_different_tags() -> None:
    first = parse_encoded(hash_password(PASSWORD, SALT, 32, 2, 1, 16))["tag"]
    second = parse_encoded(hash_password(PASSWORD, SALT[:8] + b"98765432", 32, 2, 1, 16))["tag"]
    assert first != second


def test_public_zero_iterations_are_rejected() -> None:
    with pytest.raises(ValueError):
        hash_password(PASSWORD, SALT, 32, 0, 1, 16)


def test_public_tag_length_minimum_is_four_bytes() -> None:
    assert check_params(32, 2, 1, 16, 2) is False
    assert check_params(32, 2, 1, 16, 4) is True