"""Thread-safe stateful offline mock CLI executor for SSH/Serial/CLI template tests."""

from __future__ import annotations

import ipaddress
import shlex
import threading
from typing import Callable, Mapping, Optional

from gwtest.core.adapters import CommandOutput

CliCommandHandler = Callable[[list[str]], CommandOutput]

_DEFAULT_CONFIG: dict[str, str] = {
    "hostname": "gwtest-dut",
    "lan_ip": "192.168.1.1",
    "ntp_enabled": "true",
    "dns_servers": "10.10.0.1",
}


class MockCliExecutor:
    """In-memory CommandExecutor simulating gateway SSH/CLI inspection and config commands.

    Supports built-in probes (`uname`, `uptime`, `echo`), a stateful `gwcli` key-value
    management interface (`gwcli show|get|set|reset`), and extensible custom commands
    via `register_command()`.
    """

    def __init__(self, initial_config: Optional[Mapping[str, str]] = None) -> None:
        self._lock = threading.Lock()
        self._initial_config: dict[str, str] = dict(_DEFAULT_CONFIG)
        if initial_config:
            self._initial_config.update({str(k): str(v) for k, v in initial_config.items()})
        self._config: dict[str, str] = dict(self._initial_config)
        self._history: list[tuple[str, CommandOutput]] = []
        self._custom_handlers: dict[str, CliCommandHandler] = {}

    def register_command(self, name: str, handler: CliCommandHandler) -> None:
        """Register or override a mock CLI command handler keyed by executable name."""
        clean = name.strip()
        if not clean:
            raise ValueError("CLI command name must be non-empty")
        with self._lock:
            self._custom_handlers[clean] = handler

    def unregister_command(self, name: str) -> None:
        """Remove a previously registered custom CLI command handler."""
        with self._lock:
            self._custom_handlers.pop(name.strip(), None)

    def reset(self) -> None:
        """Restore initial configuration state and clear recorded command history."""
        with self._lock:
            self._config = dict(self._initial_config)
            self._history.clear()

    def snapshot_config(self) -> dict[str, str]:
        """Return a shallow copy of the current mock configuration dictionary."""
        with self._lock:
            return dict(self._config)

    @property
    def history(self) -> tuple[tuple[str, CommandOutput], ...]:
        """Return immutable tuple of (command, CommandOutput) pairs recorded so far."""
        with self._lock:
            return tuple(self._history)

    def _validate_config_value(self, key: str, value: str) -> Optional[str]:
        if key not in self._config:
            return f"unknown configuration key '{key}'"
        if key == "hostname":
            if not value or len(value) > 63 or any(ch.isspace() for ch in value):
                return "hostname must be 1..63 non-whitespace characters"
        elif key == "lan_ip":
            try:
                ipaddress.IPv4Address(value)
            except ValueError:
                return f"invalid IPv4 address: '{value}'"
        elif key == "ntp_enabled":
            if value not in {"true", "false"}:
                return "ntp_enabled must be 'true' or 'false'"
        return None

    def _handle_gwcli_locked(self, args: list[str]) -> CommandOutput:
        if not args:
            return CommandOutput(2, "", "usage: gwcli <show|get|set|reset> [args...]\n")
        subcmd = args[0]
        if subcmd == "show":
            lines = [f"{k}={self._config[k]}" for k in sorted(self._config)]
            return CommandOutput(0, "\n".join(lines) + "\n", "")
        if subcmd == "get":
            if len(args) != 2:
                return CommandOutput(2, "", "usage: gwcli get <key>\n")
            key = args[1]
            if key not in self._config:
                return CommandOutput(1, "", f"error: unknown configuration key '{key}'\n")
            return CommandOutput(0, f"{self._config[key]}\n", "")
        if subcmd == "set":
            if len(args) != 3:
                return CommandOutput(2, "", "usage: gwcli set <key> <value>\n")
            key, value = args[1], args[2]
            err = self._validate_config_value(key, value)
            if err is not None:
                return CommandOutput(22, "", f"error: {err}\n")
            self._config[key] = value
            return CommandOutput(0, f"OK {key}={value}\n", "")
        if subcmd == "reset":
            self._config = dict(self._initial_config)
            return CommandOutput(0, "OK reset\n", "")
        return CommandOutput(2, "", f"error: unsupported gwcli subcommand '{subcmd}'\n")

    def _dispatch_locked(self, tokens: list[str]) -> CommandOutput:
        cmd, args = tokens[0], tokens[1:]
        custom = self._custom_handlers.get(cmd)
        if custom is not None:
            return custom(args)
        if cmd == "uname":
            if not args or args == ["-s"]:
                return CommandOutput(0, "Linux\n", "")
            if args == ["-a"]:
                return CommandOutput(0, "Linux gwtest-dut 6.1.0 #1 SMP mock\n", "")
            return CommandOutput(2, "", f"uname: unsupported option {' '.join(args)}\n")
        if cmd == "uptime":
            return CommandOutput(0, " 12:00:00 up 1 day,  0:00,  load average: 0.05, 0.03, 0.01\n", "")
        if cmd == "echo":
            return CommandOutput(0, " ".join(args) + "\n", "")
        if cmd == "gwcli":
            return self._handle_gwcli_locked(args)
        return CommandOutput(127, "", f"sh: {cmd}: not found\n")

    def run_command(self, remote_cmd: str) -> CommandOutput:
        """Parse and execute a single CLI command against the in-memory mock gateway."""
        text = remote_cmd.strip()
        if not text:
            result = CommandOutput(2, "", "error: empty command\n")
            with self._lock:
                self._history.append((remote_cmd, result))
            return result
        try:
            tokens = shlex.split(text)
        except ValueError as exc:
            result = CommandOutput(2, "", f"sh: syntax error: {exc}\n")
            with self._lock:
                self._history.append((remote_cmd, result))
            return result

        with self._lock:
            result = self._dispatch_locked(tokens)
            self._history.append((remote_cmd, result))
            return result
