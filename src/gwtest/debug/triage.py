"""Domain-scoped read-only diagnostic command bundles for DUT failure triage."""

from __future__ import annotations

import shlex


def build_ping_triage_command(ping_result_file: str = "") -> str:
    """Return read-only shell command capturing ping processes, optional result file, and routes."""
    parts = [
        "echo '=== PING PROCESSES ==='",
        "ps | grep '[p]ing' || echo '<none>'",
    ]
    if ping_result_file:
        quoted_header = shlex.quote(f"=== PING RESULT FILE ({ping_result_file}) ===")
        quoted_path = shlex.quote(ping_result_file)
        parts.extend(
            [
                f"echo {quoted_header}",
                f"if [ -f {quoted_path} ]; then cat {quoted_path}; else echo '<absent>'; fi",
            ]
        )
    parts.extend(
        [
            "echo '=== IP ADDRESSES ==='",
            "ip addr show 2>/dev/null || ifconfig 2>/dev/null || true",
            "echo '=== IPV6 ROUTES ==='",
            "ip -6 route show 2>/dev/null || true",
            "echo '=== RECENT LOGS ==='",
            "(logread 2>/dev/null || dmesg 2>/dev/null || true) | tail -n 40",
        ]
    )
    return "; ".join(parts)


def build_default_triage_command() -> str:
    """Return baseline gateway diagnostic command for generic failures."""
    return (
        "echo '=== UPTIME & MEMORY ==='; "
        "uptime; free -m 2>/dev/null || true; "
        "echo '=== RECENT LOGS ==='; "
        "(logread 2>/dev/null || dmesg 2>/dev/null || true) | tail -n 40"
    )


def triage_command_for_nodeid(
    nodeid: str,
    *,
    ping_result_file: str = "",
) -> str:
    """Select an appropriate read-only DUT diagnostic command based on test node ID."""
    lower = nodeid.lower()
    if "ping" in lower:
        return build_ping_triage_command(ping_result_file=ping_result_file)
    return build_default_triage_command()
