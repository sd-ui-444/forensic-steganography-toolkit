
from pathlib import Path


def scan_trailing_data(file_path: str | Path, file_format: str) -> dict:
    """
    Check whether a file contains non-structural bytes
    after its expected format boundary.

    Supported formats: PNG, BMP, WAV and PDF.
    """

    file_path = Path(file_path)

    if not file_path.is_file():
        raise FileNotFoundError(f"File not found: {file_path}")

    data = file_path.read_bytes()
    file_size = len(data)
    file_format = file_format.upper()

    end_offset = None
    method = ""

    # PNG: Find the end of the IEND chunk.
    if file_format == "PNG":
        signature = b"\x89PNG\r\n\x1a\n"

        if not data.startswith(signature):
            raise ValueError("Invalid PNG signature")

        offset = 8

        while offset + 12 <= file_size:
            chunk_length = int.from_bytes(
                data[offset:offset + 4], "big"
            )
            chunk_type = data[offset + 4:offset + 8]

            chunk_end = offset + 12 + chunk_length

            if chunk_end > file_size:
                raise ValueError("Incomplete PNG chunk")

            if chunk_type == b"IEND":
                if chunk_length != 0:
                    raise ValueError("Invalid PNG IEND chunk")

                end_offset = chunk_end
                method = "PNG IEND chunk"
                break

            offset = chunk_end

        if end_offset is None:
            raise ValueError("PNG IEND chunk not found")

    # BMP: Read the declared file size from its header.
    elif file_format == "BMP":
        if not data.startswith(b"BM") or file_size < 6:
            raise ValueError("Invalid BMP header")

        end_offset = int.from_bytes(data[2:6], "little")
        method = "BMP declared file size"

        if end_offset < 14 or end_offset > file_size:
            raise ValueError("Invalid BMP declared file size")

    # WAV: RIFF size includes the 8-byte RIFF header.
    elif file_format == "WAV":
        if (
            file_size < 12
            or data[:4] != b"RIFF"
            or data[8:12] != b"WAVE"
        ):
            raise ValueError("Invalid WAV header")

        riff_size = int.from_bytes(data[4:8], "little")
        end_offset = 8 + riff_size
        method = "WAV RIFF declared size"

        if end_offset < 12 or end_offset > file_size:
            raise ValueError("Invalid WAV RIFF size")

    # PDF: Use the last EOF marker as a boundary.
    elif file_format == "PDF":
        eof_position = data.rfind(b"%%EOF")

        if eof_position == -1:
            raise ValueError("PDF EOF marker not found")

        end_offset = eof_position + len(b"%%EOF")
        method = "PDF last EOF marker"

        # PDF files may legally end with whitespace.
        while end_offset < file_size and data[end_offset] in b" \t\r\n\f\0":
            end_offset += 1

    else:
        raise ValueError(f"Unsupported format: {file_format}")

    trailing_bytes = file_size - end_offset

    return {
        "format": file_format,
        "file_size": file_size,
        "expected_end_offset": end_offset,
        "trailing_bytes": trailing_bytes,
        "has_trailing_data": trailing_bytes > 0,
        "method": method,
    }
