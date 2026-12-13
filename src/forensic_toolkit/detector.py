
from pathlib import Path


def detect_format(file_path: str | Path) -> str:
    """
    Detect a file's actual format using its internal signature.

    The file extension is deliberately ignored.
    """ 

    file_path = Path(file_path)

    if not file_path.is_file():
        raise FileNotFoundError(f"File not found: {file_path}")

    with file_path.open("rb") as file:
        header = file.read(12)

    # PNG signature: 8 bytes
    if header.startswith(b"\x89PNG\r\n\x1a\n"):
        return "PNG"

    # BMP signature: 2 bytes
    if header.startswith(b"BM"):
        return "BMP"

    # WAV signature: RIFF at the beginning and WAVE at byte 8
    if header.startswith(b"RIFF") and header[8:12] == b"WAVE":
        return "WAV"

    # PDF signature: %PDF
    if header.startswith(b"%PDF"):
        return "PDF"

    return "UNKNOWN"
