from pathlib import Path

import numpy as np
from PIL import Image


def analyze_channel_statistics(image_path: str | Path) -> dict:
    """
    Calculate statistical properties of RGB image channels.
    """

    image_path = Path(image_path)

    if not image_path.is_file():
        raise FileNotFoundError(image_path)

    with Image.open(image_path) as image:
        if image.format not in ("PNG", "BMP"):
            raise ValueError("Only PNG and BMP images are supported.")

        image = image.convert("RGB")
        pixels = np.asarray(image, dtype=np.uint8)

        if pixels.size == 0:
            raise ValueError("Image contains no pixel data.")

    height, width, _ = pixels.shape

    channel_statistics = {}

    for index, channel_name in enumerate(("red", "green", "blue")):

        channel = pixels[:, :, index]

        channel_statistics[channel_name] = {
            "mean": float(np.mean(channel)),
            "standard_deviation": float(np.std(channel)),
            "minimum": int(np.min(channel)),
            "maximum": int(np.max(channel)),
        }

    return {
        "width": width,
        "height": height,
        "total_pixels": width * height,
        "channel_statistics": channel_statistics,
    }

def analyze_bit_planes(image_path: str | Path) -> dict:
    """
    Analyze the distribution of bits in each RGB bit plane.
    """

    image_path = Path(image_path)

    if not image_path.is_file():
        raise FileNotFoundError(image_path)

    with Image.open(image_path) as image:
        if image.format not in ("PNG", "BMP"):
            raise ValueError("Only PNG and BMP images are supported.")

        pixels = np.asarray(image.convert("RGB"), dtype=np.uint8)

    if pixels.size == 0:
        raise ValueError("Image contains no pixel data.")

    results = {}

    for index, channel_name in enumerate(("red", "green", "blue")):
        channel = pixels[:, :, index]

        results[channel_name] = {}

        for bit_position in range(8):
            bit_plane = (channel >> bit_position) & 1

            ones = int(np.sum(bit_plane))
            total = int(bit_plane.size)

            results[channel_name][f"bit_{bit_position}"] = {
                "zeros": total - ones,
                "ones": ones,
                "one_percentage": float((ones / total) * 100),
            }

    return results

def analyze_lsb_patterns(image_path: str | Path) -> dict:
    """
    Analyze the least significant bit (LSB) distribution
    across the red, green, and blue channels.
    """
    image_path = Path(image_path)

    if not image_path.is_file():
        raise FileNotFoundError(image_path)

    with Image.open(image_path) as image:
        if image.format not in ("PNG", "BMP"):
            raise ValueError("Only PNG and BMP images are supported.")

        pixels = np.asarray(image.convert("RGB"), dtype=np.uint8)

    if pixels.size == 0:
        raise ValueError("Image contains no pixel data.")

    results = {}

    for index, channel_name in enumerate(("red", "green", "blue")):
        channel = pixels[:, :, index]

        # Extract the least significant bit of every channel value.
        lsb_bits = channel & 1

        total = int(lsb_bits.size)
        ones = int(np.sum(lsb_bits))
        zeros = total - ones

        results[channel_name] = {
            "zeros": zeros,
            "ones": ones,
            "zero_percentage": float((zeros / total) * 100),
            "one_percentage": float((ones / total) * 100),
            "potential_anomaly": abs((ones / total) - 0.5) > 0.15,
        }

    return results

from pathlib import Path
from PIL import Image


def analyze_image_metadata(image_path: str | Path) -> dict:
    """Extract basic metadata from a PNG or BMP image."""

    with Image.open(image_path) as image:
        bands = image.getbands()

        metadata = {
            "format": image.format,
            "width": image.width,
            "height": image.height,
            "mode": image.mode,
            "color_channels": len(bands),
            "has_transparency": (
                "A" in bands or "transparency" in image.info
            ),
            "exif": dict(image.getexif()),
        }

    return metadata