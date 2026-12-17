from PIL import Image

from forensic_toolkit.plugins.image_plugin import ImagePlugin


def test_png_image_detection(tmp_path):
    image_path = tmp_path / "test.png"
    Image.new("RGB", (10, 10)).save(image_path)

    plugin = ImagePlugin()

    assert plugin.can_handle(image_path) is True


def test_bmp_image_detection(tmp_path):
    image_path = tmp_path / "test.bmp"
    Image.new("RGB", (10, 10)).save(image_path)

    plugin = ImagePlugin()

    assert plugin.can_handle(image_path) is True


def test_image_capacity_calculation(tmp_path):
    image_path = tmp_path / "test.png"
    Image.new("RGB", (10, 10)).save(image_path)

    plugin = ImagePlugin()
    result = plugin.analyze(image_path)

    assert result["width"] == 10
    assert result["height"] == 10
    assert result["pixels"] == 100
    assert result["channels"] == 3
    assert result["lsb_capacity_bits"] == 300
    assert result["lsb_capacity_bytes"] == 37