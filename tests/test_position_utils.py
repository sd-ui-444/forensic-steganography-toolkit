
import pytest

from forensic_toolkit.position_utils import (
    derive_position_key,
    generate_positions,
)


def test_key_derivation_is_repeatable():
    salt = b"1234567890123456"

    key1 = derive_position_key("secret123", salt)
    key2 = derive_position_key("secret123", salt)

    assert key1 == key2
    assert len(key1) == 32


def test_different_passwords_produce_different_keys():
    salt = b"1234567890123456"

    key1 = derive_position_key("password1", salt)
    key2 = derive_position_key("password2", salt)

    assert key1 != key2


def test_different_salts_produce_different_keys():
    key1 = derive_position_key("secret123", b"1234567890123456")
    key2 = derive_position_key("secret123", b"abcdefghijklmnop")

    assert key1 != key2


def test_positions_are_unique_and_in_range():
    positions = generate_positions(
        capacity=1000,
        count=100,
        key=b"test-key",
    )

    assert len(positions) == 100
    assert len(set(positions)) == 100
    assert all(0 <= position < 1000 for position in positions)


def test_position_generation_is_repeatable():
    key = b"same-key"

    first = generate_positions(1000, 100, key)
    second = generate_positions(1000, 100, key)

    assert first == second


def test_position_generation_rejects_excessive_count():
    with pytest.raises(ValueError):
        generate_positions(10, 11, b"test-key")


def test_invalid_salt_is_rejected():
    with pytest.raises(ValueError):
        derive_position_key("secret123", b"short")


def test_empty_password_is_rejected():
    with pytest.raises(ValueError):
        derive_position_key("", b"1234567890123456")
