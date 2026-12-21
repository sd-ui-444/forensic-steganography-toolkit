
from pathlib import Path
from PIL import Image

from forensic_toolkit.plugins.base import FormatPlugin
from forensic_toolkit.trailing_data import scan_trailing_data

from forensic_toolkit.image_forensics import (
    analyze_channel_statistics,
    analyze_bit_planes,
    analyze_lsb_patterns,
    analyze_image_metadata,
)


class ImagePlugin(FormatPlugin):

    SUPPORTED_FORMATS = ("PNG", "BMP")

    def can_handle(self, file_path: str | Path) -> bool:
        try:
            with Image.open(file_path) as image:
                return image.format in self.SUPPORTED_FORMATS
        except (OSError, ValueError):
            return False

    def analyze(self, file_path: str | Path) -> dict:
        with Image.open(file_path) as image:
            original_format = image.format

            if original_format not in self.SUPPORTED_FORMATS:
                raise ValueError("Unsupported image format.")

            image.load()
            rgb_image = image.convert("RGB")
            width, height = rgb_image.size

        result = scan_trailing_data(file_path, original_format)

        result.update({
            "format": original_format,
            "width": width,
            "height": height,
            "pixels": width * height,
            "channels": 3,
            "lsb_capacity_bits": width * height * 3,
            "lsb_capacity_bytes": (width * height * 3) // 8,
        })

        result["channel_statistics"] = analyze_channel_statistics(file_path)
        result["bit_planes"] = analyze_bit_planes(file_path)
        result["lsb_patterns"] = analyze_lsb_patterns(file_path)
        result["metadata"] = analyze_image_metadata(file_path)

        return result

    def embed(
        self,
        carrier_path,
        payload_path,
        output_path,
        password=None
    ):
        raise NotImplementedError(
            "Image embedding is not implemented yet."
        )

    def extract(
        self,
        carrier_path,
        output_path,
        password=None
    ):
        raise NotImplementedError(
            "Image extraction is not implemented yet."
        )
