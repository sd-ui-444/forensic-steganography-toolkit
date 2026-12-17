from forensic_toolkit.plugins.base import FormatPlugin
from forensic_toolkit.plugins.basic_plugin import BasicForensicPlugin
from forensic_toolkit.plugins.image_plugin import ImagePlugin


plugin_registry: dict[str, FormatPlugin] = {}


def register_plugin(format_name: str, plugin: FormatPlugin):
    format_name = format_name.upper()

    if format_name in plugin_registry:
        raise ValueError(f"Plugin already registered: {format_name}")

    plugin_registry[format_name] = plugin


def get_plugin(format_name: str) -> FormatPlugin:
    format_name = format_name.upper()

    if format_name not in plugin_registry:
        raise ValueError(f"No plugin registered for: {format_name}")

    return plugin_registry[format_name]


def list_plugins() -> list[str]:
    return list(plugin_registry.keys())


# Register image plugin
image_plugin = ImagePlugin()
register_plugin("PNG", image_plugin)
register_plugin("BMP", image_plugin)

# Register basic plugins for other formats
register_plugin("WAV", BasicForensicPlugin("WAV"))
register_plugin("PDF", BasicForensicPlugin("PDF"))