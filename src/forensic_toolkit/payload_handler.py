
import zlib

from forensic_toolkit.crypto_utils import (
    encrypt_payload,
    decrypt_payload,
)

from forensic_toolkit.envelope import (
    FLAG_ENCRYPTED,
    build_envelope_aad,
    serialize_envelope,
    parse_envelope,
    verify_payload_crc32,
)


def package_payload(
    payload: bytes,
    original_filename: str,
    password: str | None = None,
) -> bytes:

    if not isinstance(payload, bytes):
        raise TypeError("Payload must be bytes.")

    if not original_filename:
        raise ValueError("Original filename cannot be empty.")

    checksum = zlib.crc32(payload) & 0xFFFFFFFF

    # No password: create a normal envelope.
    if password is None:
        return serialize_envelope(
            payload,
            original_filename,
            checksum=checksum,
        )

    # Generate salt and nonce.
    import secrets

    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)

    flags = FLAG_ENCRYPTED

    # AES-GCM adds a 16-byte authentication tag.
    ciphertext_length = len(payload) + 16

    # Build authenticated metadata.
    aad = build_envelope_aad(
        original_filename,
        ciphertext_length,
        checksum,
        flags,
        salt,
        nonce,
    )

    ciphertext, _, _ = encrypt_payload(
        payload,
        password,
        salt=salt,
        nonce=nonce,
        associated_data=aad,
    )

    return serialize_envelope(
        ciphertext,
        original_filename,
        flags=flags,
        salt=salt,
        nonce=nonce,
        checksum=checksum,
    )


def extract_payload(
    envelope_data: bytes,
    password: str | None = None,
) -> tuple[str, bytes]:

    envelope, stored_payload = parse_envelope(envelope_data)

    # Normal, unencrypted envelope.
    if not (envelope.flags & FLAG_ENCRYPTED):
        return envelope.original_filename, stored_payload

    if password is None:
        raise ValueError("This payload requires a password.")

    aad = build_envelope_aad(
        envelope.original_filename,
        envelope.payload_length,
        envelope.crc32,
        envelope.flags,
        envelope.salt,
        envelope.nonce,
    )

    plaintext = decrypt_payload(
        stored_payload,
        password,
        envelope.salt,
        envelope.nonce,
        associated_data=aad,
    )

    # Verify the original plaintext after authenticated decryption.
    verify_payload_crc32(plaintext, envelope.crc32)

    return envelope.original_filename, plaintext
