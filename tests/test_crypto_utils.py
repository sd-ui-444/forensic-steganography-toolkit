
import pytest

from forensic_toolkit.crypto_utils import (
    encrypt_payload,
    decrypt_payload,
    derive_encryption_key,
)


def test_encryption_and_decryption():
    payload = b"This is my confidential file."
    password = "my-secret-password"

    ciphertext, salt, nonce = encrypt_payload(
        payload,
        password,
    )

    recovered = decrypt_payload(
        ciphertext,
        password,
        salt,
        nonce,
    )

    assert recovered == payload


def test_encryption_uses_random_salt_and_nonce():
    payload = b"Secret data"
    password = "my-password"

    result1 = encrypt_payload(payload, password)
    result2 = encrypt_payload(payload, password)

    ciphertext1, salt1, nonce1 = result1
    ciphertext2, salt2, nonce2 = result2

    assert salt1 != salt2
    assert nonce1 != nonce2
    assert ciphertext1 != ciphertext2


def test_wrong_password_is_rejected():
    ciphertext, salt, nonce = encrypt_payload(
        b"Secret data",
        "correct-password",
    )

    with pytest.raises(ValueError, match="Decryption failed"):
        decrypt_payload(
            ciphertext,
            "wrong-password",
            salt,
            nonce,
        )


def test_tampered_ciphertext_is_rejected():
    ciphertext, salt, nonce = encrypt_payload(
        b"Secret data",
        "my-password",
    )

    tampered = bytearray(ciphertext)
    tampered[0] ^= 1

    with pytest.raises(ValueError, match="Decryption failed"):
        decrypt_payload(
            bytes(tampered),
            "my-password",
            salt,
            nonce,
        )


def test_encryption_key_is_repeatable():
    salt = b"1234567890123456"

    key1 = derive_encryption_key("password", salt)
    key2 = derive_encryption_key("password", salt)

    assert key1 == key2
    assert len(key1) == 32


def test_empty_payload_can_be_encrypted():
    ciphertext, salt, nonce = encrypt_payload(
        b"",
        "my-password",
    )

    recovered = decrypt_payload(
        ciphertext,
        "my-password",
        salt,
        nonce,
    )

    assert recovered == b""


def test_empty_password_is_rejected():
    with pytest.raises(ValueError):
        encrypt_payload(b"secret", "")


def test_invalid_nonce_is_rejected():
    with pytest.raises(ValueError):
        decrypt_payload(
            b"ciphertext",
            "password",
            b"1234567890123456",
            b"short",
        )
