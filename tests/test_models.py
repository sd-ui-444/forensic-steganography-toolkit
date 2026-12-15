from forensic_toolkit.models import PayloadEnvelope, ForensicsReport


def test_payload_envelope_creation():
    envelope = PayloadEnvelope(
        version=1,
        original_filename="secret.txt",
        payload_length=100,
        crc32=123456789,
    )

    assert envelope.version == 1
    assert envelope.original_filename == "secret.txt"
    assert envelope.payload_length == 100
    assert envelope.crc32 == 123456789
    assert envelope.flags == 0
    assert envelope.salt is None
    assert envelope.nonce is None


def test_forensics_report_creation():
    report = ForensicsReport(
        file_name="image.png",
        file_path="samples/carriers/image.png",
        detected_format="PNG",
        file_size=1024,
        magic_bytes=b"\x89PNG\r\n\x1a\n",
    )

    assert report.file_name == "image.png"
    assert report.detected_format == "PNG"
    assert report.file_size == 1024
    assert report.magic_bytes.startswith(b"\x89PNG")

    assert report.metadata == {}
    assert report.trailing_data == {}
    assert report.findings == []


def test_reports_have_independent_findings():
    report1 = ForensicsReport(
        file_name="one.png",
        file_path="one.png",
        detected_format="PNG",
        file_size=100,
        magic_bytes=b"PNG",
    )

    report2 = ForensicsReport(
        file_name="two.png",
        file_path="two.png",
        detected_format="PNG",
        file_size=200,
        magic_bytes=b"PNG",
    )

    report1.findings.append("Trailing data detected")

    assert report1.findings != report2.findings
    assert report2.findings == []