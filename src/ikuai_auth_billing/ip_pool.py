"""Deterministic fixed IP pool generation."""

from __future__ import annotations

import ipaddress

from .models import IPPoolEntry


def generate_ip_pool(start: str = "192.168.220.2", end: str = "192.168.220.62") -> list[IPPoolEntry]:
    first = ipaddress.ip_address(start)
    last = ipaddress.ip_address(end)
    if first.version != 4 or last.version != 4 or first > last:
        raise ValueError("IP 地址池范围无效")
    return [IPPoolEntry(ip_address=str(ipaddress.ip_address(ip))) for ip in range(int(first), int(last) + 1)]
