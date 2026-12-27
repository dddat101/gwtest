"""Shared target validation and error helpers for service diagnostics mocks."""

from __future__ import annotations

import ipaddress
import re

_DOMAIN_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")


def is_valid_ipv4(value: str) -> bool:
    try:
        ipaddress.IPv4Address(value)
        return True
    except ValueError:
        return False


def is_valid_ipv6(value: str) -> bool:
    if "%" in value:
        return False
    try:
        ipaddress.IPv6Address(value)
        return True
    except ValueError:
        return False


def is_valid_domain(value: str) -> bool:
    if not value or len(value) > 253 or value.startswith(".") or value.endswith("."):
        return False
    return all(_DOMAIN_LABEL_RE.match(label) is not None for label in value.split("."))


def is_valid_diag_target(target: str, ip_version: str) -> bool:
    if not target or target.startswith("-"):
        return False
    is_v4 = is_valid_ipv4(target)
    is_v6 = is_valid_ipv6(target)
    if ip_version == "ipv4":
        return False if is_v6 else (is_v4 or is_valid_domain(target))
    if ip_version == "ipv6":
        return False if is_v4 else (is_v6 or is_valid_domain(target))
    return False


def is_valid_interface(name: str, existing: set[str]) -> bool:
    if not name or len(name) >= 16 or "/" in name or name in {".", ".."}:
        return False
    return name in existing


def error_400() -> tuple[int, dict[str, object]]:
    return 400, {
        "error": {
            "code": 400,
            "type": "invalid_parameter",
            "message": "Parameter(s) is invalid",
        }
    }
