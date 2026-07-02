from __future__ import annotations

import ipaddress
import socket
from time import perf_counter
from typing import Any, Dict, List, Optional

import requests
from rich import box
from rich.panel import Panel
from rich.table import Table

from logger import log_event
from report import save_report
from modules.utils import console, error, success, validate_domain, elapsed


def _resolve_ipv4(host: str) -> List[str]:
    try:
        return [info[4][0] for info in socket.getaddrinfo(host, None, socket.AF_INET)]
    except socket.gaierror:
        return []


def _resolve_ipv6(host: str) -> List[str]:
    try:
        return [info[4][0] for info in socket.getaddrinfo(host, None, socket.AF_INET6)]
    except socket.gaierror:
        return []


def _reverse_dns(address: str) -> str:
    try:
        return socket.gethostbyaddr(address)[0]
    except Exception:
        return "Unavailable"


def _fetch_geolocation(ip_address: str) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    try:
        response = requests.get(f"http://ip-api.com/json/{ip_address}", timeout=8)
        data = response.json()
        if data.get("status") == "success":
            result = {
                "country": data.get("country", "Unknown"),
                "region": data.get("regionName", "Unknown"),
                "city": data.get("city", "Unknown"),
                "isp": data.get("isp", "Unknown"),
                "org": data.get("org", "Unknown"),
                "timezone": data.get("timezone", "Unknown"),
            }
    except Exception:
        result = {}
    return result


def ip_information(target: str) -> None:
    if not validate_domain(target):
        error("Invalid hostname or IP address.")
        return

    is_ip = False
    try:
        ipaddress.ip_address(target)
        is_ip = True
    except ValueError:
        is_ip = False

    with console.status("Gathering IP and host details...", spinner="dots", spinner_style="red"):
        start = perf_counter()
        hostname = target
        ipv4_addresses: List[str] = []
        ipv6_addresses: List[str] = []
        reverse_dns = "Unavailable"
        geo_data: Dict[str, Any] = {}

        if is_ip:
            reverse_dns = _reverse_dns(target)
            try:
                hostname = socket.gethostbyaddr(target)[0]
            except Exception:
                hostname = target
            ipv4_addresses = [target] if ipaddress.ip_address(target).version == 4 else []
            ipv6_addresses = [target] if ipaddress.ip_address(target).version == 6 else []
        else:
            hostname = target
            ipv4_addresses = _resolve_ipv4(target)
            ipv6_addresses = _resolve_ipv6(target)
            if ipv4_addresses:
                reverse_dns = _reverse_dns(ipv4_addresses[0])

        public = "Unknown"
        primary_ip = ipv4_addresses[0] if ipv4_addresses else (ipv6_addresses[0] if ipv6_addresses else "")
        if primary_ip:
            ip_obj = ipaddress.ip_address(primary_ip)
            public = "Private" if ip_obj.is_private else "Public"
            if public == "Public":
                geo_data = _fetch_geolocation(primary_ip)

        response_time = elapsed(start)

    info_table = Table(box=box.MINIMAL_DOUBLE_HEAD)
    info_table.add_column("Field", style="bold red")
    info_table.add_column("Value", style="bold white")
    info_table.add_row("Hostname", hostname)
    info_table.add_row("Primary IP", primary_ip or "Unavailable")
    info_table.add_row("IPv4", ", ".join(ipv4_addresses) or "Unavailable")
    info_table.add_row("IPv6", ", ".join(ipv6_addresses) or "Unavailable")
    info_table.add_row("Reverse DNS", reverse_dns)
    info_table.add_row("Network Type", public)
    info_table.add_row("Response Time", f"{response_time:.2f} ms")

    console.print(Panel(info_table, title="[bold red]IP Information[/]", border_style="red"))

    if geo_data:
        geo_table = Table(box=box.SIMPLE_HEAVY)
        geo_table.add_column("Location", style="bold red")
        geo_table.add_column("Value", style="bold white")
        for key, value in geo_data.items():
            geo_table.add_row(key.title(), str(value))
        console.print(Panel(geo_table, title="[bold red]Geolocation[/]", border_style="red"))

    report_data: Dict[str, Any] = {
        "hostname": hostname,
        "ipv4": ipv4_addresses,
        "ipv6": ipv6_addresses,
        "reverse_dns": reverse_dns,
        "network_type": public,
        "geolocation": geo_data,
        "response_time_ms": response_time,
    }
    save_report("IP Information", target, report_data)
    success("IP information collection completed.")
    log_event("IP Information", target, f"NetworkType={public}")
