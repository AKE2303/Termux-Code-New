from __future__ import annotations

import ipaddress
import os
import re
import socket
import time
from datetime import datetime
from typing import Optional
from urllib.parse import urlparse

from rich.console import Console

console = Console()
DOMAIN_REGEX = re.compile(
    r"^(?=.{1,253}$)(?!-)(?:[A-Za-z0-9-]{1,63}(?<!-))(?:\.[A-Za-z0-9-]{1,63}(?<!-))*$"
)


def clear() -> None:
    os.system("cls" if os.name == "nt" else "clear")


def pause(message: str = "Press Enter to continue...") -> None:
    console.print()
    console.input(f"[bold white]{message}[/]")


def line(length: int = 60) -> None:
    console.rule(char="─", style="red")


def header(title: str) -> None:
    console.rule(f"[bold red]{title}[/]")


def success(text: str) -> None:
    console.print(f"[bold green][+] {text}[/]")


def error(text: str) -> None:
    console.print(f"[bold red][-] {text}[/]")


def warning(text: str) -> None:
    console.print(f"[bold yellow][!] {text}[/]")


def info(text: str) -> None:
    console.print(f"[bold white][*] {text}[/]")


def now() -> str:
    return datetime.now().strftime("%H:%M:%S")


def resolve_ip(host: str) -> Optional[str]:
    try:
        return socket.gethostbyname(host)
    except socket.error:
        return None


def timer() -> float:
    return time.perf_counter()


def elapsed(start: float) -> float:
    return round((time.perf_counter() - start) * 1000, 2)


def validate_url(url: str) -> Optional[str]:
    url = url.strip()
    if not url:
        return None

    if not url.startswith(("http://", "https://")):
        url = f"https://{url}"

    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return None

    return url


def validate_domain(domain: str) -> bool:
    domain = domain.strip()
    if not domain:
        return False

    try:
        ipaddress.ip_address(domain)
        return True
    except ValueError:
        pass

    return bool(DOMAIN_REGEX.match(domain))
