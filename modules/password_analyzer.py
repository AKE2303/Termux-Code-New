from __future__ import annotations

import math
import string
from typing import Any, Dict, List

from rich import box
from rich.panel import Panel
from rich.table import Table

from logger import log_event
from report import save_report
from modules.utils import console, error, success


def _estimate_entropy(password: str) -> float:
    pool = 0
    if any(c.islower() for c in password):
        pool += 26
    if any(c.isupper() for c in password):
        pool += 26
    if any(c.isdigit() for c in password):
        pool += 10
    if any(not c.isalnum() for c in password):
        pool += len(string.punctuation)

    return round(len(password) * math.log2(pool), 2) if pool else 0.0


def _strength_rating(entropy: float) -> str:
    if entropy >= 120:
        return "Very Strong"
    if entropy >= 80:
        return "Strong"
    if entropy >= 60:
        return "Moderate"
    if entropy >= 40:
        return "Weak"
    return "Very Weak"


def _build_suggestions(password: str) -> List[str]:
    suggestions: List[str] = []
    if len(password) < 12:
        suggestions.append("Use at least 12 characters.")
    if not any(c.isupper() for c in password):
        suggestions.append("Add uppercase letters.")
    if not any(c.islower() for c in password):
        suggestions.append("Add lowercase letters.")
    if not any(c.isdigit() for c in password):
        suggestions.append("Include numbers.")
    if not any(not c.isalnum() for c in password):
        suggestions.append("Use symbols and punctuation.")
    if len({*password}) < len(password) * 0.6:
        suggestions.append("Avoid repeated characters.")
    if len(suggestions) == 0:
        suggestions.append("Maintain this strong password strategy.")
    return suggestions


def _render_statistics(password: str, entropy: float, rating: str, suggestions: List[str]) -> None:
    length = len(password)
    upper = sum(c.isupper() for c in password)
    lower = sum(c.islower() for c in password)
    numbers = sum(c.isdigit() for c in password)
    symbols = sum(not c.isalnum() for c in password)

    table = Table(box=box.SIMPLE_HEAVY)
    table.add_column("Metric", style="bold red")
    table.add_column("Value", style="bold white")
    table.add_row("Length", str(length))
    table.add_row("Uppercase", str(upper))
    table.add_row("Lowercase", str(lower))
    table.add_row("Digits", str(numbers))
    table.add_row("Symbols", str(symbols))
    table.add_row("Entropy", f"{entropy:.2f} bits")
    table.add_row("Strength", rating)

    console.print(Panel(table, title="[bold red]Password Statistics[/]", border_style="red"))
    suggestion_panel = Panel(
        "\n".join(f"- {suggestion}" for suggestion in suggestions),
        title="[bold red]Suggestions[/]",
        border_style="red",
    )
    console.print(suggestion_panel)


def analyze_password(password: str) -> None:
    if not password:
        error("Password cannot be empty.")
        return

    entropy = _estimate_entropy(password)
    strength = _strength_rating(entropy)
    suggestions = _build_suggestions(password)

    _render_statistics(password, entropy, strength, suggestions)
    save_report(
        "Password Analyzer",
        "Password Strength",
        {
            "length": len(password),
            "uppercase": sum(c.isupper() for c in password),
            "lowercase": sum(c.islower() for c in password),
            "digits": sum(c.isdigit() for c in password),
            "symbols": sum(not c.isalnum() for c in password),
            "entropy_bits": entropy,
            "strength": strength,
            "suggestions": suggestions,
        },
    )
    success("Password analysis completed.")
    log_event("Password Analyzer", "Password check", f"Strength={strength}")
