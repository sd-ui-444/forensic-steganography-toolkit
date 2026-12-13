
from forensic_toolkit.plugins.base import FormatPlugin


# Stores all registered plugins.
plugin_registry: dict[str, FormatPlugin] = {}


def register_plugin(format_name: str, plugin: FormatPlugin):
    """
    Register a plugin using its format name.
    """

    format_name = format_name.upper()

    if format_name in plugin_registry:
        raise ValueError(f"Plugin already registered: {format_name}")

    plugin_registry[format_name] = plugin


def get_plugin(format_name: str) -> FormatPlugin:
    """
    Retrieve a plugin using its format name.
    """

    format_name = format_name.upper()

    if format_name not in plugin_registry:
        raise ValueError(f"No plugin registered for: {format_name}")

    return plugin_registry[format_name]


def list_plugins() -> list[str]:
    """
    Return all registered format names.
    """

    return list(plugin_registry.keys())



from forensic_toolkit.plugins.basic_plugin import BasicForensicPlugin


# Register our initial supported formats.
for format_name in ("PNG", "BMP", "WAV", "PDF"):
    register_plugin(
        format_name,
        BasicForensicPlugin(format_name)
    )

