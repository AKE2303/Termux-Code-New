import platform
import sys
from datetime import datetime

from pyfiglet import Figlet
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

console = Console()


def display_banner(version: str, author: str) -> None:
    """Render the application banner and runtime metadata."""

    figlet = Figlet(font="slant")
    banner_text = figlet.renderText("AKE Security Toolkit")
    console.print(f"[bold red]{banner_text}[/]", justify="center")

    info_table = Table.grid(padding=(0, 2))
    info_table.add_column(style="bold white")
    info_table.add_column(style="bright_white")
    info_table.add_row("Version", version)
    info_table.add_row("Author", author)
    info_table.add_row("Python", platform.python_version())
    info_table.add_row("Platform", platform.system())
    info_table.add_row("Time", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))

    console.print(Panel(info_table, title="[bold red]AKE Security Toolkit[/]", border_style="red"))
