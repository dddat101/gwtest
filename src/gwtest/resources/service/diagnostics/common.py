"""Shared parsing helpers for /service/diagnostics/* responses."""

from __future__ import annotations

from typing import Mapping, Sequence

from gwtest.core import ApiSchemaError


def extract_ip_address_used(body: Mapping[str, object]) -> str:
    """Extract resolved IP field supporting all historical schema casings."""
    for key in ("IPAddressUsed", "IpAddressUsed", "ipAddressUsed"):
        value = body.get(key)
        if isinstance(value, str):
            return value
    raise ApiSchemaError(
        "Response missing IPAddressUsed / IpAddressUsed / ipAddressUsed string field"
    )


def extract_messages(body: Mapping[str, object]) -> tuple[str, ...]:
    """Extract normalized tuple of output lines from a diagnostics response."""
    raw = body.get("msg")
    if raw is None:
        return ()
    if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes)):
        raise ApiSchemaError(f"Expected 'msg' array, got {type(raw).__name__}")
    lines: list[str] = []
    for item in raw:
        if not isinstance(item, str):
            raise ApiSchemaError(f"Expected string items in 'msg', got {type(item).__name__}")
        lines.append(item)
    return tuple(lines)


extract_ping_messages = extract_messages
