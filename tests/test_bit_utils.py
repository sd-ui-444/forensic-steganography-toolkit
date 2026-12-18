from forensic_toolkit.bit_utils import bytes_to_bits, bits_to_bytes


def test_bytes_to_bits():
    assert bytes_to_bits(b"A") == [0, 1, 0, 0, 0, 0, 0, 1]


def test_bits_to_bytes():
    bits = [0, 1, 0, 0, 0, 0, 0, 1]
    assert bits_to_bytes(bits) == b"A"


def test_round_trip():
    original = b"Hello World"
    bits = bytes_to_bits(original)
    recovered = bits_to_bytes(bits)

    assert recovered == original