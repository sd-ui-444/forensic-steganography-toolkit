
import pytest

from forensic_toolkit.envelope import (
    serialize_envelope,
    parse_envelope,
)


def test_envelope_round_trip():
    payload = b"This is my secret file."
    filename = "secret.txt"

    encoded = serialize_envelope(payload, filename)

    envelope, recovered_payload = parse_envelope(encoded)

    assert envelope.original_filename == filename
    assert envelope.payload_length == len(payload)
    assert recovered_payload == payload


def test_envelope_preserves_salt_nonce_and_flags():
    payload = b"Secret data"

    encoded = serialize_envelope(
        payload,
        "secret.pdf",
        flags=1,
        salt=b"1234567890123456",
        nonce=b"123456789012",
    )

    envelope, recovered_payload = parse_envelope(encoded)

    assert envelope.flags == 1
    assert envelope.salt == b"1234567890123456"
    assert envelope.nonce == b"123456789012"
    assert recovered_payload == payload


def test_invalid_marker_is_rejected():
    encoded = bytearray(
        serialize_envelope(b"data", "file.txt")
    )

    encoded[0] = 0

    with pytest.raises(ValueError, match="marker"):
        parse_envelope(bytes(encoded))


def test_corrupted_payload_is_rejected():
    encoded = bytearray(
        serialize_envelope(b"secret data", "file.txt")
    )

    encoded[-1] ^= 1

    with pytest.raises(ValueError, match="CRC32"):
        parse_envelope(bytes(encoded))


def test_incomplete_envelope_is_rejected():
    encoded = serialize_envelope(b"secret", "file.txt")

    with pytest.raises(ValueError):
        parse_envelope(encoded[:-2])


def test_extra_data_is_rejected():
    encoded = serialize_envelope(b"secret", "file.txt")

    with pytest.raises(ValueError, match="extra data"):
        parse_envelope(encoded + b"extra")


def test_empty_filename_is_rejected():
    with pytest.raises(ValueError):
        serialize_envelope(b"secret", "")


def test_wrong_data_type_is_rejected():
    with pytest.raises(TypeError):
        serialize_envelope("secret", "file.txt")


def test_empty_payload_is_supported():
    encoded = serialize_envelope(b"", "empty.txt")

    envelope, payload = parse_envelope(encoded)

    assert envelope.payload_length == 0
    assert payload == b""
