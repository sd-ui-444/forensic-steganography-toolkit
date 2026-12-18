
from PIL import Image
import pytest
TEST_KEY = b"test-key-for-image-lsb"

from forensic_toolkit.image_lsb import (
    embed_bits_in_image,
    extract_bits_from_image,
)


def test_embed_and_extract_bits(tmp_path):
    input_path = tmp_path / "original.png"
    output_path = tmp_path / "stego.png"

    # Create a small blank RGB image.
    image = Image.new("RGB", (10, 10), color=(100, 150, 200))
    image.save(input_path)

    # Binary representation of the letter A.
    original_bits = [0, 1, 0, 0, 0, 0, 0, 1]

    embed_bits_in_image(input_path, output_path, original_bits, TEST_KEY)

    extracted_bits = extract_bits_from_image(
        output_path,
        len(original_bits), TEST_KEY
    )

    assert extracted_bits == original_bits
    assert output_path.exists()


def test_original_image_remains_unchanged(tmp_path):
    input_path = tmp_path / "original.png"
    output_path = tmp_path / "stego.png"

    image = Image.new("RGB", (10, 10), color=(100, 150, 200))
    image.save(input_path)

    original_bytes = input_path.read_bytes()

    embed_bits_in_image(input_path, output_path, [1, 0, 1, 0], TEST_KEY)

    assert input_path.read_bytes() == original_bytes


def test_embedding_rejects_insufficient_capacity(tmp_path):
    input_path = tmp_path / "small.png"
    output_path = tmp_path / "output.png"

    image = Image.new("RGB", (1, 1), color=(100, 150, 200))
    image.save(input_path)

    # A 1x1 RGB image can store only 3 bits.
    with pytest.raises(ValueError):
        embed_bits_in_image(input_path, output_path, [1, 0, 1, 0], TEST_KEY)


def test_embedding_rejects_same_input_and_output(tmp_path):
    input_path = tmp_path / "original.png"

    image = Image.new("RGB", (10, 10), color=(100, 150, 200))
    image.save(input_path)

    with pytest.raises(ValueError):
        embed_bits_in_image(input_path, input_path, [1, 0, 1], TEST_KEY)


def test_extraction_rejects_excessive_bit_count(tmp_path):
    input_path = tmp_path / "original.png"

    image = Image.new("RGB", (1, 1), color=(100, 150, 200))
    image.save(input_path)

    with pytest.raises(ValueError):
        extract_bits_from_image(input_path, 4, TEST_KEY)



def test_wrong_key_does_not_recover_original_bits(tmp_path):
    input_path = tmp_path / "original.png"
    output_path = tmp_path / "stego.png"

    image = Image.new("RGB", (10, 10), color=(100, 150, 200))
    image.save(input_path)

    original_bits = [0, 1, 0, 0, 0, 0, 0, 1]

    embed_bits_in_image(
        input_path, output_path, original_bits, b"correct-key"
    )

    extracted_bits = extract_bits_from_image(
        output_path, len(original_bits), b"wrong-key"
    )

    assert extracted_bits != original_bits


def test_different_keys_produce_different_positions():
    from forensic_toolkit.position_utils import generate_positions

    positions1 = generate_positions(1000, 100, b"key-one")
    positions2 = generate_positions(1000, 100, b"key-two")

    assert positions1 != positions2
