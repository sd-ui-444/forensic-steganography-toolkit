
import hashlib
import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


PBKDF2_ITERATIONS = 600_000


def derive_encryption_key(password: str, salt: bytes) -> bytes:
    if not password:
        raise ValueError("Password cannot be empty.")

    if len(salt) != 16:
        raise ValueError("Salt must be exactly 16 bytes.")

    encryption_salt = b"steganoo-encryption:" + salt

    return hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        encryption_salt,
        PBKDF2_ITERATIONS,
        dklen=32,
    )



def encrypt_payload(
    payload: bytes,
    password: str,
    salt: bytes | None = None,
    nonce: bytes | None = None,
    associated_data: bytes | None = None,
) -> tuple[bytes, bytes, bytes]:

    if not isinstance(payload, bytes):
        raise TypeError("Payload must be bytes.")

    if not password:
        raise ValueError("Password cannot be empty.")

    if salt is None:
        salt = secrets.token_bytes(16)

    if nonce is None:
        nonce = secrets.token_bytes(12)

    if len(salt) != 16:
        raise ValueError("Salt must be exactly 16 bytes.")

    if len(nonce) != 12:
        raise ValueError("Nonce must be exactly 12 bytes.")

    key = derive_encryption_key(password, salt)

    aes = AESGCM(key)

    ciphertext = aes.encrypt(
        nonce,
        payload,
        associated_data,
    )

    return ciphertext, salt, nonce



def decrypt_payload(
    ciphertext: bytes,
    password: str,
    salt: bytes,
    nonce: bytes,
    associated_data: bytes | None = None,
) -> bytes:

    if not isinstance(ciphertext, bytes):
        raise TypeError("Ciphertext must be bytes.")

    if not password:
        raise ValueError("Password cannot be empty.")

    if len(nonce) != 12:
        raise ValueError("Nonce must be exactly 12 bytes.")

    key = derive_encryption_key(password, salt)

    aes = AESGCM(key)

    try:
        return aes.decrypt(
            nonce,
            ciphertext,
            associated_data,
        )
    except InvalidTag as error:
        raise ValueError(
            "Decryption failed: wrong password or corrupted data."
        ) from error
