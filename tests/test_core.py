
import pytest
from forensic_toolkit.models import ForensicsReport
from PIL import Image

from forensic_toolkit.core import inspect_file
from forensic_toolkit.registry import (
    get_plugin,
    list_plugins,
)


def test_all_plugins_registered():
    formats = list_plugins()

    assert "PNG" in formats
    assert "BMP" in formats
    assert "WAV" in formats
    assert "PDF" in formats


def test_get_png_plugin():
    plugin = get_plugin("PNG")
    assert "PNG" in plugin.SUPPORTED_FORMATS
    assert "BMP" in plugin.SUPPORTED_FORMATS


def test_inspect_png(tmp_path):
    file_path = tmp_path / "test.png"

    # Create a valid 10 x 10 PNG image
    Image.new("RGB", (10, 10)).save(file_path)

    # Append extra data to simulate trailing data
    with file_path.open("ab") as file:
        file.write(b"EXTRA")

    result = inspect_file(file_path)

    assert result["format"] == "PNG"
    assert result["analysis"]["has_trailing_data"] is True
    assert result["analysis"]["trailing_bytes"] == 5


def test_unknown_file_rejected(tmp_path):
    file_path = tmp_path / "unknown.bin"
    file_path.write_bytes(b"Hello World")

    with pytest.raises(ValueError):
        inspect_file(file_path)


def test_inspect_returns_forensics_report(tmp_path):
    file_path = tmp_path / "clean.png"

    # Create a valid PNG image without trailing data
    Image.new("RGB", (10, 10)).save(file_path)

    result = inspect_file(file_path)

    assert isinstance(result["report"], ForensicsReport)
    assert result["report"].detected_format == "PNG"
    assert result["report"].file_name == "clean.png"
    assert result["report"].findings == []
