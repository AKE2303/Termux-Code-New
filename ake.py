from __future__ import annotations

from time import perf_counter

from rich.console import Console
from rich.panel import Panel
from rich.prompt import Prompt
from rich.table import Table
from rich import box

from banner import display_banner
from logger import log_event
from modules.dns_lookup import dns_lookup
from modules.hash_tools import hash_menu
from modules.http_scanner import http_security_scan
from modules.ip_info import ip_information
from modules.password_analyzer import analyze_password
from modules.utils import clear, pause, success

VERSION = "1.0.0"
AUTHOR = "AKE Security Toolkit"

console = Console()


def _render_menu() -> None:
    menu_table = Table(box=box.SIMPLE_HEAVY, expand=True)
    menu_table.add_column("Option", style="bold red", justify="center", no_wrap=True)
    menu_table.add_column("Module", style="bold white")

    menu_table.add_row("1", "HTTP Security Scanner")
    menu_table.add_row("2", "Password Strength Analyzer")
    menu_table.add_row("3", "Hash Generator")
    menu_table.add_row("4", "DNS Lookup")
    menu_table.add_row("5", "IP Information")
    menu_table.add_row("0", "Exit")

    console.print(Panel(menu_table, title="[bold red]Main Menu[/]", border_style="red"))


def main() -> None:
    start_time = perf_counter()

    clear()
    display_banner(VERSION, AUTHOR)

    while True:
        try:
            _render_menu()
            choice = Prompt.ask("Select an option", choices=["0", "1", "2", "3", "4", "5"], default="0")

            if choice == "1":
                target = Prompt.ask("Enter target URL")
                http_security_scan(target)
                log_event("HTTP Security Scanner", target, "Completed")

            elif choice == "2":
                password = Prompt.ask("Enter password to analyze", password=True)
                analyze_password(password)
                log_event("Password Analyzer", "Password strength check", "Completed")

            elif choice == "3":
                hash_menu()
                log_event("Hash Tools", "Hash operation", "Completed")

            elif choice == "4":
                domain = Prompt.ask("Enter domain or hostname")
                dns_lookup(domain)
                log_event("DNS Lookup", domain, "Completed")

            elif choice == "5":
                host = Prompt.ask("Enter hostname or IP address")
                ip_information(host)
                log_event("IP Information", host, "Completed")

            elif choice == "0":
                elapsed_seconds = perf_counter() - start_time
                success("Thank you for using AKE Security Toolkit.")
                console.print(
                    Panel(
                        f"Execution Time: {elapsed_seconds:.2f} seconds",
                        title="[bold red]Session Summary[/]",
                        border_style="red",
                    )
                )
                break

            pause()
            clear()

        except KeyboardInterrupt:
            console.print("\n[bold red]Keyboard interrupt detected. Exiting gracefully...[/]")
            break
        except Exception as exc:  # pragma: no cover
            console.print(f"[bold red]Unexpected error: {exc}[/]")
            pause()
            clear()


if __name__ == "__main__":
    main()