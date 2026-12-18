
import pytest

from forensic_toolkit.payload_handler import (
    package_payload,
    extract_payload,
)
from forensic_toolkit.envelope import (
    HEADER_SIZE,
    verify_payload_crc32,
)


def test_unencrypted_payload_round_trip():
    original = b"Hello, steganography!"

    packaged = package_payload(original, "secret.txt")

    filename, extracted = extract_payload(packaged)

    assert filename == "secret.txt"
    assert extracted == original


def test_encrypted_payload_round_trip():
    original = b"This is a confidential message."

    packaged = package_payload(
        original,
        "secret.txt",
        password="test123",
    )

    filename, extracted = extract_payload(
        packaged,
        password="test123",
    )

    assert filename == "secret.txt"
    assert extracted == original


def test_wrong_password_is_rejected():
    packaged = package_payload(
        b"Secret data",
        "secret.txt",
        password="correct-password",
    )

    with pytest.raises(ValueError, match="Decryption failed"):
        extract_payload(
            packaged,
            password="wrong-password",
        )


def test_missing_password_is_rejected():
    packaged = package_payload(
        b"Secret data",
        "secret.txt",
        password="test123",
    )

    with pytest.raises(ValueError, match="requires a password"):
        extract_payload(packaged)


def test_tampered_ciphertext_is_rejected():
    packaged = package_payload(
        b"Secret data",
        "secret.txt",
        password="test123",
    )

    tampered = bytearray(packaged)
    tampered[-1] ^= 1

    with pytest.raises(ValueError, match="Decryption failed"):
        extract_payload(bytes(tampered), password="test123")


def test_tampered_metadata_is_rejected():
    packaged = package_payload(
        b"Secret data",
        "secret.txt",
        password="test123",
    )

    tampered = bytearray(packaged)

    # Modify the first byte of the stored filename.
    tampered[HEADER_SIZE] ^= 1

    with pytest.raises(ValueError, match="Decryption failed"):
        extract_payload(bytes(tampered), password="test123")


def test_crc32_verification_rejects_corruption():
    original = b"Original payload"
    corrupted = b"Corrupted payload"

    import zlib

    expected_crc = zlib.crc32(original) & 0xFFFFFFFF

    with pytest.raises(ValueError, match="CRC32"):
        verify_payload_crc32(corrupted, expected_crc)
