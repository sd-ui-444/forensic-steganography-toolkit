
from pathlib import Path

from forensic_toolkit.detector import detect_format
from forensic_toolkit.registry import get_plugin


def inspect_file(file_path: str | Path) -> dict:
    """
    Identify a file, select its plugin,
    and perform structural forensic analysis.
    """

    file_path = Path(file_path)

    detected_format = detect_format(file_path)

    if detected_format == "UNKNOWN":
        raise ValueError("Unsupported or unknown file format.")

    plugin = get_plugin(detected_format)

    if not plugin.can_handle(file_path):
        raise ValueError("The selected plugin cannot handle this file.")

    analysis = plugin.analyze(file_path)

    return {
        "file_name": file_path.name,
        "format": detected_format,
        "analysis": analysis,
    }
