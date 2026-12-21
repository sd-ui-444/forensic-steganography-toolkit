
from pathlib import Path

from PIL import Image

from forensic_toolkit.lsb_utils import set_lsb, get_lsb
from forensic_toolkit.position_utils import generate_positions


def embed_bits_in_image(
    input_path: str | Path,
    output_path: str | Path,
    bits: list[int],
    key: bytes,
    start_offset: int = 0,
) -> None:
    """
    Embed bits at password-derived pseudorandom RGB positions.
    """

    input_path = Path(input_path)
    output_path = Path(output_path)

    if input_path.resolve() == output_path.resolve():
        raise ValueError("Input and output paths must be different.")

    if any(bit not in (0, 1) for bit in bits):
        raise ValueError("Bits must contain only 0 or 1.")

    with Image.open(input_path) as original:
        image_format = original.format

        if image_format not in ("PNG", "BMP"):
            raise ValueError("Only PNG and BMP images are supported.")

        image = original.convert("RGB")

    width, height = image.size
    capacity = width * height * 3

    if not 0 <= start_offset <= capacity:
        raise ValueError("Invalid starting offset.")

    available_capacity = capacity - start_offset
 
    if len(bits) > available_capacity:
        raise ValueError("Payload is too large for this image.")

    positions = generate_positions(
        available_capacity,
        len(bits),
        key
    )

    positions = [position + start_offset for position in positions]
    pixels = image.load()

    for bit, position in zip(bits, positions):
        pixel_index, channel_index = divmod(position, 3)

        x = pixel_index % width
        y = pixel_index // width

        channels = list(pixels[x, y])

        channels[channel_index] = set_lsb(
            channels[channel_index],
            bit,
        )

        pixels[x, y] = tuple(channels)

    image.save(output_path, format=image_format)


def extract_bits_from_image(
    image_path: str | Path,
    bit_count: int,
    key: bytes,
    start_offset: int = 0
) -> list[int]:
    """
    Extract bits using the same pseudorandom RGB positions.
    """

    image_path = Path(image_path)

    if bit_count < 0:
        raise ValueError("Bit count cannot be negative.")

    with Image.open(image_path) as original:
        if original.format not in ("PNG", "BMP"):
            raise ValueError("Only PNG and BMP images are supported.")

        image = original.convert("RGB")

    width, height = image.size
    capacity = width * height * 3

    if not 0 <= start_offset <= capacity:
        raise ValueError("Invalid starting offset.")

    available_capacity = capacity - start_offset

    if bit_count > available_capacity:
        raise ValueError("Requested bits exceed image capacity.")

    positions = generate_positions(
        available_capacity,
        bit_count,
        key
    )

    positions = [position + start_offset for position in positions]
    pixels = image.load()

    extracted_bits = []

    for position in positions:
        pixel_index, channel_index = divmod(position, 3)

        x = pixel_index % width
        y = pixel_index // width

        channel_value = pixels[x, y][channel_index]

        extracted_bits.append(get_lsb(channel_value))

    return extracted_bits
