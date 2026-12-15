from dataclasses import dataclass, field


@dataclass
class PayloadEnvelope:
    """Stores the metadata required to package a hidden payload."""

    version: int
    original_filename: str
    payload_length: int
    crc32: int

    flags: int = 0
    salt: bytes | None = None
    nonce: bytes | None = None


@dataclass
class ForensicsReport:
    """Stores the results of inspecting a file."""

    file_name: str
    file_path: str
    detected_format: str
    file_size: int
    magic_bytes: bytes

    metadata: dict = field(default_factory=dict)
    trailing_data: dict = field(default_factory=dict)
    findings: list = field(default_factory=list)