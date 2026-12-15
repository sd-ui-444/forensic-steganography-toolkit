from pathlib import Path

from forensic_toolkit.detector import detect_format
from forensic_toolkit.registry import get_plugin
from forensic_toolkit.models import ForensicsReport


def inspect_file(file_path: str | Path) -> dict:
    file_path = Path(file_path)

    detected_format = detect_format(file_path)

    if detected_format == "UNKNOWN":
        raise ValueError("Unsupported or unknown file format.")

    plugin = get_plugin(detected_format)

    if not plugin.can_handle(file_path):
        raise ValueError("The selected plugin cannot handle this file.")

    analysis = plugin.analyze(file_path)

    with file_path.open("rb") as file:
        magic_bytes = file.read(12)

    report = ForensicsReport(
        file_name=file_path.name,
        file_path=str(file_path),
        detected_format=detected_format,
        file_size=analysis["file_size"],
        magic_bytes=magic_bytes,
        trailing_data=analysis,
        findings=(
            ["Trailing data detected"]
            if analysis["has_trailing_data"]
            else []
        ),
    )

    return {
        "file_name": report.file_name,
        "format": report.detected_format,
        "analysis": analysis,
        "report": report,
    }