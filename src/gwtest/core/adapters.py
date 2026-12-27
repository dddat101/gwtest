"""Transport-agnostic configuration adapter primitives (SSH, Serial, external, or custom)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Protocol, runtime_checkable

from .config import DebugConfig
from .exceptions import GwTestError


@dataclass(frozen=True)
class CommandOutput:
    """Result of executing a single command on a DUT via any command-oriented transport."""

    return_code: int
    stdout: str
    stderr: str

    @property
    def ok(self) -> bool:
        return self.return_code == 0


@runtime_checkable
class CommandExecutor(Protocol):
    """Protocol satisfied by SSH, Serial, external script, and mock command collectors."""

    def run_command(self, remote_cmd: str) -> CommandOutput: ...


@runtime_checkable
class ConfigAdapter(Protocol):
    """Minimal contract for non-HTTP gateway configuration/inspection adapters."""

    @property
    def name(self) -> str: ...

    def run(self, command: str) -> CommandOutput: ...

    def check_run(self, command: str) -> str: ...


class CommandConfigAdapter:
    """Wraps any CommandExecutor (SSH, Serial, external script, or custom) as a ConfigAdapter."""

    def __init__(self, name: str, executor: CommandExecutor) -> None:
        if not name or not name.strip():
            raise ValueError("ConfigAdapter name must be non-empty")
        self._name = name.strip()
        self._executor = executor

    @property
    def name(self) -> str:
        return self._name

    def run(self, command: str) -> CommandOutput:
        """Execute a command and return its raw CommandOutput without raising on non-zero exit."""
        return self._executor.run_command(command)

    def check_run(self, command: str) -> str:
        """Execute a command, returning stdout or raising GwTestError on non-zero exit."""
        result = self.run(command)
        if not result.ok:
            detail = (result.stderr or result.stdout or "").strip()
            raise GwTestError(
                f"Adapter '{self._name}' command failed (rc={result.return_code}): "
                f"{detail or 'no output'}"
            )
        return result.stdout

    @classmethod
    def from_debug_config(
        cls,
        config: DebugConfig,
        *,
        executor: Optional[CommandExecutor] = None,
    ) -> CommandConfigAdapter:
        """Build a CommandConfigAdapter from DebugConfig using existing SSH/Serial/External collectors."""
        if executor is not None:
            return cls(config.transport, executor)
        # Local import avoids circular dependency between gwtest.core and gwtest.debug.
        from gwtest.debug import FailureTriageManager

        collector = FailureTriageManager(config).resolve_collector()
        adapter_name = (
            "external"
            if config.transport == "external" or config.external_collector is not None
            else config.transport
        )
        return cls(adapter_name, collector)
