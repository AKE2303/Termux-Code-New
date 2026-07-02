from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Dict, Optional

from rich import box
from rich.panel import Panel
from rich.prompt import Prompt
from rich.table import Table

from logger import log_event
from report import save_report
from modules.utils import console, error, success

ALGORITHMS: Dict[str, str] = {
    "1": "md5",
    "2": "sha1",
    "3": "sha224",
    "4": "sha256",
    "5": "sha384",
    "6": "sha512",
    "7": "sha3_256",
    "8": "sha3_512",
    "9": "blake2b",
    "10": "blake2s",
}


def _render_algorithm_table() -> None:
    table = Table(box=box.SIMPLE_HEAVY)
    table.add_column("Option", style="bold red", justify="center")
    table.add_column("Algorithm", style="bold white")

    for key, value in ALGORITHMS.items():
        table.add_row(key, value.upper())

    console.print(Panel(table, title="[bold red]Hash Algorithms[/]", border_style="red"))


def _select_algorithm() -> Optional[str]:
    _render_algorithm_table()
    choice = Prompt.ask("Select algorithm", choices=list(ALGORITHMS.keys()), default="4")
    return ALGORITHMS.get(choice)


def calculate_text_hash(text: str, algorithm: str) -> str:
    digest = hashlib.new(algorithm)
    digest.update(text.encode("utf-8"))
    return digest.hexdigest()


def calculate_file_hash(path: Path, algorithm: str) -> str:
    digest = hashlib.new(algorithm)
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(4096), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _save_hash_report(title: str, target: str, data: Dict[str, str]) -> None:
    save_report("Hash Tools", target, {"operation": title, **data})


def text_hash() -> None:
    console.print(Panel("[bold red]Text Hash[/]", border_style="red"))
    text = Prompt.ask("Enter text to hash")
    algorithm = _select_algorithm()
    if algorithm is None:
        error("Invalid algorithm selection.")
        return

    result = calculate_text_hash(text, algorithm)
    console.print(Panel(result, title=f"[bold red]{algorithm.upper()} Hash[/]", border_style="red"))
    _save_hash_report("Text Hash", algorithm.upper(), {"input": text, "hash": result})
    success("Text hash generated and exported.")
    log_event("Hash Tools", algorithm.upper(), "Text hash completed")


def file_hash() -> None:
    console.print(Panel("[bold red]File Hash[/]", border_style="red"))
    path_str = Prompt.ask("Enter file path")
    path = Path(path_str).expanduser()
    if not path.is_file():
        error("File not found.")
        return

    algorithm = _select_algorithm()
    if algorithm is None:
        error("Invalid algorithm selection.")
        return

    result = calculate_file_hash(path, algorithm)
    console.print(Panel(result, title=f"[bold red]{algorithm.upper()} Hash[/]", border_style="red"))
    _save_hash_report("File Hash", path.name, {"algorithm": algorithm.upper(), "hash": result})
    success("File hash generated and exported.")
    log_event("Hash Tools", path.name, "File hash completed")


def compare_hash() -> None:
    console.print(Panel("[bold red]Compare Hash[/]", border_style="red"))
    left_hash = Prompt.ask("Enter first hash").strip().lower()
    right_hash = Prompt.ask("Enter second hash").strip().lower()
    status = "Match" if left_hash == right_hash else "Mismatch"

    result_text = (
        f"[bold white]Hash 1:[/] {left_hash}\n"
        f"[bold white]Hash 2:[/] {right_hash}\n"
        f"[bold white]Result:[/] {status}"
    )
    console.print(
        Panel(
            result_text,
            title="[bold red]Compare Result[/]",
            border_style="red",
        )
    )
    _save_hash_report("Compare Hash", status, {"hash_1": left_hash, "hash_2": right_hash, "result": status})
    success("Hash comparison completed.")
    log_event("Hash Tools", status, "Compare hash completed")


def hash_menu() -> None:
    while True:
        table = Table(box=box.SIMPLE_HEAVY)
        table.add_column("Option", style="bold red", justify="center")
        table.add_column("Action", style="bold white")
        table.add_row("1", "Text Hash")
        table.add_row("2", "File Hash")
        table.add_row("3", "Compare Hash")
        table.add_row("0", "Back")
        console.print(Panel(table, title="[bold red]Hash Tools[/]", border_style="red"))

        choice = Prompt.ask("Choose an action", choices=["0", "1", "2", "3"], default="0")

        if choice == "1":
            text_hash()
        elif choice == "2":
            file_hash()
        elif choice == "3":
            compare_hash()
        elif choice == "0":
            break
        else:
            error("Invalid option.")
