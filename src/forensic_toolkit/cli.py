import typer
from rich.console import Console
from rich.table import Table

from forensic_toolkit.core import inspect_file
from forensic_toolkit.registry import list_plugins
from forensic_toolkit.image_steganography import (
    embed_file_in_image,
    extract_file_from_image,
)

app = typer.Typer(
    help="Forensic Toolkit and Steganographer"
)

console = Console()


@app.command()
def inspect(file_path: str):
    """Inspect a file and check for trailing data."""

    try:
        result = inspect_file(file_path)
        analysis = result["analysis"]

        table = Table(title="Forensic Analysis Report")
        table.add_column("Property", style="cyan")
        table.add_column("Result", style="green")

        table.add_row("File name", result["file_name"])
        table.add_row("Detected format", result["format"])
        table.add_row(
            "Magic bytes",
            result["report"].magic_bytes.hex(" ").upper(),
        )
        table.add_row("File size", str(analysis["file_size"]))
        table.add_row(
            "Trailing data",
            "Yes" if analysis["has_trailing_data"] else "No"
        )
        table.add_row(
            "Trailing bytes",
            str(analysis["trailing_bytes"])
        )
        table.add_row("Detection method", analysis["method"])

        console.print(table)
        if analysis["format"] in ("PNG", "BMP"):
            metadata = analysis["metadata"]

            metadata_table = Table(title="Image Metadata")
            metadata_table.add_column("Property", style="cyan")
            metadata_table.add_column("Value", style="green")

            metadata_table.add_row("Format", str(metadata["format"]))
            metadata_table.add_row("Dimensions", f"{metadata['width']} x {metadata['height']}")
            metadata_table.add_row("Color mode", str(metadata["mode"]))
            metadata_table.add_row("Color channels", str(metadata["color_channels"]))
            metadata_table.add_row("Transparency", str(metadata["has_transparency"]))
            metadata_table.add_row("EXIF entries", str(len(metadata["exif"])))

            console.print(metadata_table)

            
            display_image_forensics(analysis)

    except (FileNotFoundError, ValueError) as error:
        console.print(f"[red]Error:[/red] {error}")

def display_image_forensics(analysis: dict):
    # Channel statistics
    stats = analysis["channel_statistics"]["channel_statistics"]

    stats_table = Table(title="RGB Channel Statistics")
    stats_table.add_column("Channel", style="cyan")
    stats_table.add_column("Mean")
    stats_table.add_column("Standard Deviation")
    stats_table.add_column("Minimum")
    stats_table.add_column("Maximum")

    for channel, values in stats.items():
        stats_table.add_row(
            channel.capitalize(),
            f"{values['mean']:.2f}",
            f"{values['standard_deviation']:.2f}",
            str(values["minimum"]),
            str(values["maximum"]),
        )

    console.print(stats_table)

    # LSB patterns
    lsb = analysis["lsb_patterns"]

    lsb_table = Table(title="LSB Pattern Analysis")
    lsb_table.add_column("Channel", style="cyan")
    lsb_table.add_column("Zeros")
    lsb_table.add_column("Ones")
    lsb_table.add_column("Zero %")
    lsb_table.add_column("One %")
    lsb_table.add_column("Potential Anomaly")

    for channel, values in lsb.items():
        anomaly = (
            "[yellow]Yes[/yellow]"
            if values["potential_anomaly"]
            else "[green]No[/green]"
        )

        lsb_table.add_row(
            channel.capitalize(),
            str(values["zeros"]),
            str(values["ones"]),
            f"{values['zero_percentage']:.2f}%",
            f"{values['one_percentage']:.2f}%",
            anomaly,
        )

    console.print(lsb_table)

    # Bit-plane analysis
    bit_planes = analysis["bit_planes"]

    bit_table = Table(title="Bit Plane Analysis")
    bit_table.add_column("Channel", style="cyan")
    bit_table.add_column("Bit Plane")
    bit_table.add_column("Zeros")
    bit_table.add_column("Ones")
    bit_table.add_column("One %")

    for channel, planes in bit_planes.items():
        for plane_name, values in planes.items():
            bit_table.add_row(
                channel.capitalize(),
                plane_name,
                str(values["zeros"]),
                str(values["ones"]),
                f"{values['one_percentage']:.2f}%",
            )

    console.print(bit_table)

@app.command()
def plugins():
    """Display all registered forensic plugins."""

    console.print("[bold cyan]Registered Plugins:[/bold cyan]")

    for plugin in list_plugins():
        console.print(f" - {plugin}")


if __name__ == "__main__":
    app()

@app.command()
def embed(
    carrier: str,
    payload: str,
    output: str = typer.Option(..., "--output", "-o"),
    password: str | None = typer.Option(None, "--password"),
):
    """Embed a payload inside a PNG or BMP image."""

    try:
        stats = embed_file_in_image(
            carrier_path=carrier,
            payload_path=payload,
            output_path=output,
            password=password,
        )

        console.print("\n[green]Embedding successful![/green]")
        console.print(f"Output image: {output}")

        table = Table(title="Embedding Summary")
        table.add_column("Property", style="cyan")
        table.add_column("Value", style="green")

        table.add_row(
            "Original payload size",
            f"{stats['payload_size_bytes']} bytes",
        )
        table.add_row(
            "Envelope size",
            f"{stats['envelope_size_bytes']} bytes",
        )
        table.add_row(
            "Total embedded bits",
            f"{stats['embedded_bits']} bits",
        )
        table.add_row(
            "Carrier capacity",
            f"{stats['capacity_bits']} bits",
        )
        table.add_row(
            "Capacity used",
            f"{stats['capacity_used_percent']:.4f}%",
        )

        console.print(table)

    except (OSError, ValueError) as error:
        console.print(f"[red]Error:[/red] {error}")

@app.command()
def extract(
    image: str,
    output_dir: str = typer.Option(
        "recovered",
        "--output-dir",
        "-d",
    ),
    password: str | None = typer.Option(None, "--password"),
):
    """Extract a hidden payload from a PNG or BMP image."""

    try:
        recovered_path = extract_file_from_image(
            image_path=image,
            output_dir=output_dir,
            password=password,
        )

        console.print("[green]Extraction successful![/green]")
        console.print(f"Recovered file: {recovered_path}")

    except (OSError, ValueError) as error:
        console.print(f"[red]Error:[/red] {error}")

