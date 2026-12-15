import typer
from rich.console import Console
from rich.table import Table

from forensic_toolkit.core import inspect_file
from forensic_toolkit.registry import list_plugins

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

    except (FileNotFoundError, ValueError) as error:
        console.print(f"[red]Error:[/red] {error}")


@app.command()
def plugins():
    """Display all registered forensic plugins."""

    console.print("[bold cyan]Registered Plugins:[/bold cyan]")

    for plugin in list_plugins():
        console.print(f" - {plugin}")


if __name__ == "__main__":
    app()