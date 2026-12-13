
from pathlib import Path

from forensic_toolkit.detector import detect_format
from forensic_toolkit.trailing_data import scan_trailing_data
from forensic_toolkit.plugins.base import FormatPlugin


class BasicForensicPlugin(FormatPlugin):
    """
    Initial plugin for structural file analysis.

    Embedding and extraction will be implemented
    in the format-specific plugins later.
    """

    def __init__(self, format_name: str):
        self.format_name = format_name.upper()

    def can_handle(self, file_path: str | Path) -> bool:
        return detect_format(file_path) == self.format_name

    def analyze(self, file_path: str | Path) -> dict:
        result = scan_trailing_data(file_path, self.format_name)

        return result

    def embed(self, carrier_path, payload_path, output_path, password=None):
        raise NotImplementedError(
            f"Embedding is not implemented for {self.format_name} yet."
        )

    def extract(self, carrier_path, output_path, password=None):
        raise NotImplementedError(
            f"Extraction is not implemented for {self.format_name} yet."
        )
