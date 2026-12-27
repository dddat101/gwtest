"""Template CLI/SSH resource client built on top of transport-agnostic ConfigAdapter."""

from __future__ import annotations

import shlex
from dataclasses import dataclass

from gwtest.core import CommandOutput, ConfigAdapter, GwTestError


@dataclass(frozen=True)
class SystemConfigState:
    """Immutable snapshot of basic gateway system settings parsed from CLI output."""

    hostname: str
    lan_ip: str
    ntp_enabled: bool


class SystemCliResource:
    """Typed gateway system CLI client working identically over SSH, Serial, external, or mock CLI."""

    def __init__(self, adapter: ConfigAdapter) -> None:
        self._adapter = adapter

    @property
    def adapter(self) -> ConfigAdapter:
        return self._adapter

    def run_raw(self, command: str) -> CommandOutput:
        """Execute an arbitrary raw CLI command without raising on non-zero exit."""
        return self._adapter.run(command)

    def get_kernel_name(self) -> str:
        """Query the gateway OS kernel name via `uname -s`."""
        return self._adapter.check_run("uname -s").strip()

    def get_config(self, key: str) -> str:
        """Read a single configuration key via `gwcli get <key>`."""
        cmd = f"gwcli get {shlex.quote(key)}"
        return self._adapter.check_run(cmd).strip()

    def set_config(self, key: str, value: str, *, check: bool = True) -> CommandOutput:
        """Update a configuration key via `gwcli set <key> <value>`."""
        cmd = f"gwcli set {shlex.quote(key)} {shlex.quote(value)}"
        if check:
            stdout = self._adapter.check_run(cmd)
            return CommandOutput(0, stdout, "")
        return self._adapter.run(cmd)

    def get_system_state(self) -> SystemConfigState:
        """Fetch and parse `gwcli show` key=value output into a typed SystemConfigState."""
        raw = self._adapter.check_run("gwcli show")
        parsed: dict[str, str] = {}
        for line in raw.splitlines():
            stripped = line.strip()
            if not stripped or "=" not in stripped:
                continue
            k, v = stripped.split("=", 1)
            parsed[k.strip()] = v.strip()

        missing = [k for k in ("hostname", "lan_ip", "ntp_enabled") if k not in parsed]
        if missing:
            raise GwTestError(
                f"System CLI output missing required keys ({', '.join(missing)}): {raw[:200]!r}"
            )
        return SystemConfigState(
            hostname=parsed["hostname"],
            lan_ip=parsed["lan_ip"],
            ntp_enabled=parsed["ntp_enabled"].lower() == "true",
        )
