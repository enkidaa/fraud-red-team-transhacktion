"""Constraints 2 and 3: only test cards, synthetic identities and documentation IPs.

Error messages never contain the rejected value.
"""

from __future__ import annotations

import ipaddress
from functools import lru_cache
from pathlib import Path

import yaml

DOC_NETWORKS = tuple(
    ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
)
DEFAULT_BINS_PATH = Path("config/test_bins.yaml")


class NonTestData(ValueError):
    pass


def luhn_valid(number: str) -> bool:
    if not number.isdigit() or not 12 <= len(number) <= 19:
        return False
    total = 0
    for i, ch in enumerate(reversed(number)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


@lru_cache(maxsize=4)
def load_test_bins(path: str = str(DEFAULT_BINS_PATH)) -> dict[str, dict]:
    with open(path, encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    return {str(k): v for k, v in data["bins"].items()}


def check_card(pan: str, bins_path: str = str(DEFAULT_BINS_PATH)) -> dict:
    """Accept only Luhn-valid PANs on a fictitious project BIN. Returns the BIN info."""
    bins = load_test_bins(bins_path)
    info = bins.get(pan[:6])
    if info is None or not luhn_valid(pan):
        raise NonTestData("card rejected: not a project test card (number not logged)")
    return info


def check_ip(ip: str) -> None:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError as exc:
        raise NonTestData("ip rejected: not an IP address") from exc
    if not any(addr in net for net in DOC_NETWORKS):
        raise NonTestData("ip rejected: only documentation ranges (RFC 5737) are allowed")


def check_email(email: str, allowed_domains: list[str]) -> None:
    domain = email.rsplit("@", 1)[-1].lower()
    if not any(domain == d or domain.endswith("." + d) for d in allowed_domains) and not domain.endswith(".test"):
        raise NonTestData("email rejected: only reserved test domains are allowed")
