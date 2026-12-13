
from forensic_toolkit.trailing_data import scan_trailing_data


def test_png_trailing_data(tmp_path):
    png = (
        b"\x89PNG\r\n\x1a\n"
        + b"\x00\x00\x00\x00"  # IEND chunk length
        + b"IEND"
        + b"\x00\x00\x00\x00"  # CRC placeholder
        + b"SECRET"
    )

    file_path = tmp_path / "test.png"
    file_path.write_bytes(png)

    result = scan_trailing_data(file_path, "PNG")

    assert result["has_trailing_data"] is True
    assert result["trailing_bytes"] == 6


def test_bmp_trailing_data(tmp_path):
    bmp_header = b"BM" + (14).to_bytes(4, "little")
    bmp = bmp_header + b"\x00" * 8 + b"EXTRA"

    file_path = tmp_path / "test.bmp"
    file_path.write_bytes(bmp)

    result = scan_trailing_data(file_path, "BMP")

    assert result["has_trailing_data"] is True
    assert result["trailing_bytes"] == 5


def test_wav_trailing_data(tmp_path):
    wav = (
        b"RIFF"
        + (4).to_bytes(4, "little")
        + b"WAVE"
        + b"EXTRA"
    )

    file_path = tmp_path / "test.wav"
    file_path.write_bytes(wav)

    result = scan_trailing_data(file_path, "WAV")

    assert result["has_trailing_data"] is True
    assert result["trailing_bytes"] == 5


def test_pdf_trailing_data(tmp_path):
    pdf = b"%PDF-1.7\n%%EOF\nEXTRA"

    file_path = tmp_path / "test.pdf"
    file_path.write_bytes(pdf)

    result = scan_trailing_data(file_path, "PDF")

    assert result["has_trailing_data"] is True
    assert result["trailing_bytes"] == 5


def test_png_without_trailing_data(tmp_path):
    png = (
        b"\x89PNG\r\n\x1a\n"
        + b"\x00\x00\x00\x00"
        + b"IEND"
        + b"\x00\x00\x00\x00"
    )

    file_path = tmp_path / "clean.png"
    file_path.write_bytes(png)

    result = scan_trailing_data(file_path, "PNG")

    assert result["has_trailing_data"] is False
    assert result["trailing_bytes"] == 0
