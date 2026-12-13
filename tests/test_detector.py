
from pathlib import Path

import pytest

from forensic_toolkit.detector import detect_format


def test_detect_png(tmp_path):
    file_path = tmp_path / "image.png"
    file_path.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 20)

    assert detect_format(file_path) == "PNG"


def test_detect_bmp(tmp_path):
    file_path = tmp_path / "image.bmp"
    file_path.write_bytes(b"BM" + b"\x00" * 20)

    assert detect_format(file_path) == "BMP"


def test_detect_wav(tmp_path):
    file_path = tmp_path / "audio.wav"
    file_path.write_bytes(b"RIFF" + b"\x00" * 4 + b"WAVE")

    assert detect_format(file_path) == "WAV"


def test_detect_pdf(tmp_path):
    file_path = tmp_path / "document.pdf"
    file_path.write_bytes(b"%PDF-1.7" + b"\x00" * 20)

    assert detect_format(file_path) == "PDF"


def test_ignore_file_extension(tmp_path):
    file_path = tmp_path / "secret.txt"
    file_path.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 20)

    assert detect_format(file_path) == "PNG"


def test_unknown_format(tmp_path):
    file_path = tmp_path / "unknown.bin"
    file_path.write_bytes(b"Hello World")

    assert detect_format(file_path) == "UNKNOWN"


def test_missing_file():
    with pytest.raises(FileNotFoundError):
        detect_format(Path("does_not_exist.png"))
