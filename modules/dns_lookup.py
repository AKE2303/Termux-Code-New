from __future__ import annotations

import ipaddress
from time import perf_counter
from typing import Any, Dict, List

import dns.exception
import dns.reversename
import dns.resolver
from rich import box
from rich.panel import Panel
from rich.table import Table

from logger import log_event
from report import save_report
from modules.utils import console, elapsed, error, success, validate_domain


def _query_records(domain: str, record_type: str) -> List[str]:
    try:
        answers = dns.resolver.resolve(domain, record_type, lifetime=8)
        return [str(answer).strip() for answer in answers]
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers, dns.exception.Timeout):
        return []
    except Exception:
        return []


def _render_record_table(title: str, values: List[str]) -> Table:
    table = Table(box=box.SIMPLE_HEAVY)
    table.add_column("Record", style="bold white")
    if not values:
        table.add_row("No records found")
        return table
    for value in values:
        table.add_row(value)
    return table


def _reverse_lookup(address: str) -> str:
    try:
        reverse_name = dns.reversename.from_address(address)
        answers = dns.resolver.resolve(reverse_name, "PTR", lifetime=8)
        return ", ".join(str(answer) for answer in answers)
    except Exception:
        return "Unavailable"


def dns_lookup(domain: str) -> None:
    if not validate_domain(domain):
        error("Invalid domain or IP address.")
        return

    is_ip = False
    try:
        ipaddress.ip_address(domain)
        is_ip = True
    except ValueError:
        is_ip = False

    with console.status("Resolving DNS records...", spinner="dots", spinner_style="red"):
        start = perf_counter()
        if is_ip:
            reverse = _reverse_lookup(domain)
            response_time = elapsed(start)
            console.print(Panel(f"Reverse DNS: {reverse}", title="[bold red]Reverse Lookup[/]", border_style="red"))
            save_report("DNS Lookup", domain, {"reverse_dns": reverse, "response_time_ms": response_time})
            success("Reverse DNS lookup completed.")
            log_event("DNS Lookup", domain, "Reverse lookup completed")
            return

        record_types = ["A", "AAAA", "MX", "TXT", "NS", "CNAME", "SOA"]
        results: Dict[str, List[str]] = {}
        for record_type in record_types:
            results[record_type] = _query_records(domain, record_type)
        if results["A"]:
            reverse = _reverse_lookup(results["A"][0])
        else:
            reverse = "Unavailable"
        response_time = elapsed(start)

    summary = Table(box=box.MINIMAL_DOUBLE_HEAD)
    summary.add_column("Domain", style="bold red")
    summary.add_column("Response Time", style="bold white")
    summary.add_row(domain, f"{response_time:.2f} ms")
    console.print(Panel(summary, title="[bold red]DNS Lookup Summary[/]", border_style="red"))

    for record_type, values in results.items():
        console.print(Panel(_render_record_table(record_type, values), title=f"[bold red]{record_type} Records[/]", border_style="red"))

    console.print(Panel(f"Reverse DNS: {reverse}", title="[bold red]Reverse Lookup[/]", border_style="red"))
    save_report("DNS Lookup", domain, {"records": results, "reverse_dns": reverse, "response_time_ms": response_time})
    success("DNS lookup completed.")
    log_event("DNS Lookup", domain, "Completed")
