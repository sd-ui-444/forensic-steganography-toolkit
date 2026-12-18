
import struct
import zlib

from forensic_toolkit.models import PayloadEnvelope


MAGIC = b"STG1"
VERSION = 1
FLAG_ENCRYPTED = 0x01

HEADER_FORMAT = ">4sBBHQIBB"
HEADER_SIZE = struct.calcsize(HEADER_FORMAT)


def verify_payload_crc32(payload: bytes, expected_crc32: int) -> None:
    actual_crc32 = zlib.crc32(payload) & 0xFFFFFFFF

    if actual_crc32 != expected_crc32:
        raise ValueError("Payload CRC32 verification failed.")


def build_envelope_aad(
    original_filename: str,
    payload_length: int,
    checksum: int,
    flags: int,
    salt: bytes,
    nonce: bytes,
) -> bytes:

    filename_bytes = original_filename.encode("utf-8")

    header = struct.pack(
        HEADER_FORMAT,
        MAGIC,
        VERSION,
        flags,
        len(filename_bytes),
        payload_length,
        checksum,
        len(salt),
        len(nonce),
    )

    return header + filename_bytes + salt + nonce


def serialize_envelope(
    payload: bytes,
    original_filename: str,
    flags: int = 0,
    salt: bytes = b"",
    nonce: bytes = b"",
    checksum: int | None = None,
) -> bytes:

    if not isinstance(payload, bytes):
        raise TypeError("Payload must be bytes.")

    if not original_filename:
        raise ValueError("Original filename cannot be empty.")

    if not 0 <= flags <= 255:
        raise ValueError("Flags must be between 0 and 255.")

    filename_bytes = original_filename.encode("utf-8")

    if len(filename_bytes) > 65535:
        raise ValueError("Filename is too long.")

    if len(salt) > 255 or len(nonce) > 255:
        raise ValueError("Salt or nonce is too long.")

    if checksum is None:
        checksum = zlib.crc32(payload) & 0xFFFFFFFF

    if not 0 <= checksum <= 0xFFFFFFFF:
        raise ValueError("Checksum must be a valid CRC32 value.")

    header = struct.pack(
        HEADER_FORMAT,
        MAGIC,
        VERSION,
        flags,
        len(filename_bytes),
        len(payload),
        checksum,
        len(salt),
        len(nonce),
    )

    return header + filename_bytes + salt + nonce + payload


def parse_envelope(data: bytes) -> tuple[PayloadEnvelope, bytes]:

    if len(data) < HEADER_SIZE:
        raise ValueError("Envelope is too small.")

    (
        magic,
        version,
        flags,
        filename_length,
        payload_length,
        checksum,
        salt_length,
        nonce_length,
    ) = struct.unpack(HEADER_FORMAT, data[:HEADER_SIZE])

    if magic != MAGIC:
        raise ValueError("Invalid payload marker.")

    if version != VERSION:
        raise ValueError("Unsupported envelope version.")

    metadata_end = (
        HEADER_SIZE
        + filename_length
        + salt_length
        + nonce_length
    )

    expected_end = metadata_end + payload_length

    if len(data) < expected_end:
        raise ValueError("Envelope is incomplete.")

    if len(data) > expected_end:
        raise ValueError("Unexpected extra data after envelope.")

    filename_start = HEADER_SIZE
    filename_end = filename_start + filename_length

    try:
        original_filename = data[filename_start:filename_end].decode("utf-8")
    except UnicodeDecodeError as error:
        raise ValueError("Invalid filename encoding.") from error

    if not original_filename:
        raise ValueError("Original filename cannot be empty.")

    salt_start = filename_end
    salt_end = salt_start + salt_length

    salt = data[salt_start:salt_end]

    nonce_end = salt_end + nonce_length
    nonce = data[salt_end:nonce_end]

    payload = data[nonce_end:expected_end]

    if not (flags & FLAG_ENCRYPTED):
        verify_payload_crc32(payload, checksum)

    envelope = PayloadEnvelope(
        version=version,
        original_filename=original_filename,
        payload_length=payload_length,
        crc32=checksum,
        flags=flags,
        salt=salt,
        nonce=nonce,
    )

    return envelope, payload
