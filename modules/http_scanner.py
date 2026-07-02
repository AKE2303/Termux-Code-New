from __future__ import annotations

from time import perf_counter
from typing import Any, Dict, List
from urllib.parse import urlparse

import requests
from rich import box
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table

from logger import log_event
from report import save_report
from modules.utils import console, elapsed, error, success, validate_url

SECURITY_HEADERS = {
    "Strict-Transport-Security": "HSTS",
    "Content-Security-Policy": "CSP",
    "X-Frame-Options": "Clickjacking Protection",
    "X-Content-Type-Options": "MIME Protection",
    "Referrer-Policy": "Referrer Policy",
    "Permissions-Policy": "Permissions Policy",
}

USER_AGENT = "AKE-Security-Toolkit/1.0"


def _parse_cookie_attributes(cookie: str) -> Dict[str, Any]:
    attrs = {"name": "", "secure": False, "httponly": False, "samesite": "None"}
    parts = [part.strip() for part in cookie.split(";") if part.strip()]
    if parts:
        attrs["name"] = parts[0].split("=", 1)[0]
    for part in parts[1:]:
        key = part.split("=", 1)[0].strip().lower()
        if key == "secure":
            attrs["secure"] = True
        elif key == "httponly":
            attrs["httponly"] = True
        elif key == "samesite":
            attrs["samesite"] = part.split("=", 1)[1].strip()
    return attrs


def _collect_cookie_headers(response: requests.Response) -> List[str]:
    cookie_headers: List[str] = []
    try:
        cookie_headers = response.raw.headers.get_all("Set-Cookie") or []
    except Exception:
        header_value = response.headers.get("Set-Cookie")
        if header_value:
            cookie_headers = [header_value]
    return cookie_headers


def _build_summary_table(parsed_url: urlparse, response: requests.Response, response_time: float, score: int) -> Table:
    table = Table(grid_style="red", box=box.MINIMAL_DOUBLE_HEAD)
    table.add_column("Field", style="bold red", no_wrap=True)
    table.add_column("Value", style="bold white")

    table.add_row("Target", parsed_url.netloc)
    table.add_row("HTTPS", "YES" if parsed_url.scheme == "https" else "NO")
    table.add_row("Status Code", str(response.status_code))
    table.add_row("Server", response.headers.get("Server", "Unknown"))
    table.add_row("Content-Type", response.headers.get("Content-Type", "Unknown"))
    table.add_row("Redirects", str(len(response.history)))
    table.add_row("Response Time", f"{response_time:.2f} ms")
    table.add_row("Security Score", f"{score}%")

    return table


def _render_security_headers(response: requests.Response) -> Table:
    table = Table(box=box.SIMPLE_HEAVY)
    table.add_column("Header", style="bold white")
    table.add_column("Status", style="bold red")

    for header in SECURITY_HEADERS:
        present = header in response.headers
        status = "[green]Present[/]" if present else "[red]Missing[/]"
        table.add_row(header, status)

    return table


def _render_cookies(response: requests.Response) -> Table:
    table = Table(box=box.SIMPLE_HEAVY)
    table.add_column("Cookie", style="bold white")
    table.add_column("Secure", style="bold red")
    table.add_column("HttpOnly", style="bold red")
    table.add_column("SameSite", style="bold white")

    cookie_headers = _collect_cookie_headers(response)
    if not cookie_headers:
        table.add_row("No cookies detected", "-", "-", "-")
        return table

    for cookie in cookie_headers:
        attrs = _parse_cookie_attributes(cookie)
        table.add_row(
            attrs["name"],
            "[green]Yes[/]" if attrs["secure"] else "[red]No[/]",
            "[green]Yes[/]" if attrs["httponly"] else "[red]No[/]",
            attrs["samesite"].title(),
        )

    return table


def http_security_scan(url: str) -> None:
    normalized_url = validate_url(url)
    if normalized_url is None:
        error("Invalid URL format.")
        return

    with console.status("Scanning target...", spinner="dots", spinner_style="red"):
        start = perf_counter()
        try:
            response = requests.get(
                normalized_url,
                timeout=10,
                allow_redirects=True,
                headers={"User-Agent": USER_AGENT},
            )
        except requests.exceptions.RequestException as exc:
            error(f"Unable to complete request: {exc}")
            log_event("HTTP Security Scanner", normalized_url, "Failed", error=str(exc))
            return

        response_time = elapsed(start)

    parsed_url = urlparse(response.url)

    with Progress(SpinnerColumn(style="red"), TextColumn("{task.description}"), transient=True) as progress:
        task = progress.add_task("Analyzing response...", total=3)
        header_table = _render_security_headers(response)
        progress.advance(task)
        cookie_table = _render_cookies(response)
        progress.advance(task)
        score = int(sum(1 for header in SECURITY_HEADERS if header in response.headers) / len(SECURITY_HEADERS) * 100)
        summary_table = _build_summary_table(parsed_url, response, response_time, score)
        progress.advance(task)

    console.print(Panel(summary_table, title="[bold red]Scan Summary[/]", border_style="red"))
    console.print(Panel(header_table, title="[bold red]Security Headers[/]", border_style="red"))
    console.print(Panel(cookie_table, title="[bold red]Cookie Analysis[/]", border_style="red"))

    report_data: Dict[str, Any] = {
        "target": parsed_url.netloc,
        "url": response.url,
        "https": parsed_url.scheme == "https",
        "status_code": response.status_code,
        "server": response.headers.get("Server", "Unknown"),
        "content_type": response.headers.get("Content-Type", "Unknown"),
        "redirects": len(response.history),
        "response_time_ms": round(response_time, 2),
        "security_score": score,
        "security_headers": {header: header in response.headers for header in SECURITY_HEADERS},
        "cookies": [_parse_cookie_attributes(cookie) for cookie in _collect_cookie_headers(response)],
    }

    save_report("HTTP Security Scanner", parsed_url.netloc, report_data)
    success("HTTP security scan completed successfully.")
    log_event("HTTP Security Scanner", parsed_url.netloc, f"Score={score}%")
