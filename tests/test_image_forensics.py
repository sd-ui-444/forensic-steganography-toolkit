import numpy as np
import pytest
from PIL import Image

from forensic_toolkit.image_forensics import (
    analyze_channel_statistics,
    analyze_bit_planes,
)
from forensic_toolkit.image_forensics import (
    analyze_channel_statistics,
    analyze_bit_planes,
    analyze_lsb_patterns,
)
from forensic_toolkit.image_forensics import analyze_image_metadata


@pytest.fixture
def sample_image(tmp_path):
    image_path = tmp_path / "sample.png"

    pixels = np.array(
        [
            [[0, 1, 2], [255, 254, 253]],
            [[10, 20, 30], [100, 110, 120]],
        ],
        dtype=np.uint8,
    )

    Image.fromarray(pixels, mode="RGB").save(image_path)

    return image_path


def test_channel_statistics(sample_image):
    result = analyze_channel_statistics(sample_image)

    assert result["width"] == 2
    assert result["height"] == 2
    assert result["total_pixels"] == 4

    assert result["channel_statistics"]["red"]["minimum"] == 0
    assert result["channel_statistics"]["red"]["maximum"] == 255

    assert result["channel_statistics"]["green"]["minimum"] == 1
    assert result["channel_statistics"]["green"]["maximum"] == 254

    assert result["channel_statistics"]["blue"]["minimum"] == 2
    assert result["channel_statistics"]["blue"]["maximum"] == 253


def test_bit_plane_analysis(sample_image):
    result = analyze_bit_planes(sample_image)

    # Red channel values: 0, 255, 10, 100
    red_bit_0 = result["red"]["bit_0"]

    assert red_bit_0["zeros"] == 3
    assert red_bit_0["ones"] == 1
    assert red_bit_0["one_percentage"] == 25.0


def test_bit_plane_counts_are_correct(sample_image):
    result = analyze_bit_planes(sample_image)

    for channel in ("red", "green", "blue"):
        for bit_position in range(8):
            bit_plane = result[channel][f"bit_{bit_position}"]

            assert bit_plane["zeros"] + bit_plane["ones"] == 4
            assert 0 <= bit_plane["one_percentage"] <= 100


def test_missing_image_raises_error(tmp_path):
    missing_path = tmp_path / "missing.png"

    with pytest.raises(FileNotFoundError):
        analyze_channel_statistics(missing_path)

    with pytest.raises(FileNotFoundError):
        analyze_bit_planes(missing_path)

def test_lsb_pattern_analysis(sample_image):
    result = analyze_lsb_patterns(sample_image)

    # Red values: 0, 255, 10, 100
    red = result["red"]

    assert red["zeros"] == 3
    assert red["ones"] == 1
    assert red["zero_percentage"] == 75.0
    assert red["one_percentage"] == 25.0


def test_lsb_counts_are_correct(sample_image):
    result = analyze_lsb_patterns(sample_image)

    for channel in ("red", "green", "blue"):
        stats = result[channel]

        assert stats["zeros"] + stats["ones"] == 4
        assert stats["zero_percentage"] + stats["one_percentage"] == 100.0
        assert result["red"]["potential_anomaly"] is True


def test_lsb_analysis_missing_file(tmp_path):
    missing_path = tmp_path / "missing.png"

    with pytest.raises(FileNotFoundError):
        analyze_lsb_patterns(missing_path)

def test_analyze_image_metadata_rgb(tmp_path):
    image_path = tmp_path / "test.png"

    image = Image.new("RGB", (100, 50))
    image.save(image_path)

    metadata = analyze_image_metadata(image_path)

    assert metadata["format"] == "PNG"
    assert metadata["width"] == 100
    assert metadata["height"] == 50
    assert metadata["mode"] == "RGB"
    assert metadata["color_channels"] == 3
    assert metadata["has_transparency"] is False


def test_analyze_image_metadata_rgba(tmp_path):
    image_path = tmp_path / "transparent.png"

    image = Image.new("RGBA", (100, 50))
    image.save(image_path)

    metadata = analyze_image_metadata(image_path)

    assert metadata["has_transparency"] is True
    assert metadata["color_channels"] == 4


def test_analyze_image_metadata_palette_transparency(tmp_path):
    image_path = tmp_path / "palette.png"

    image = Image.new("P", (100, 50))
    image.save(image_path, transparency=0)

    metadata = analyze_image_metadata(image_path)

    assert metadata["mode"] == "P"
    assert metadata["has_transparency"] is True