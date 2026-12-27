"""Unit tests for transport-agnostic config adapter primitives."""

from __future__ import annotations

from pathlib import Path

import pytest

from gwtest import (
    CommandConfigAdapter,
    CommandOutput,
    ConfigAdapter,
    DebugConfig,
    GwTestError,
)
from gwtest.debug import ExternalScriptCollector, SerialDutCollector, SshDutCollector

pytestmark = pytest.mark.unit


class _FakeExecutor:
    def __init__(self, reply: CommandOutput) -> None:
        self.reply = reply
        self.commands: list[str] = []

    def run_command(self, remote_cmd: str) -> CommandOutput:
        self.commands.append(remote_cmd)
        return self.reply


def test_command_config_adapter_runs_and_checks_exit_code() -> None:
    executor = _FakeExecutor(CommandOutput(return_code=0, stdout="ok\n", stderr=""))
    adapter = CommandConfigAdapter("ssh", executor)
    assert isinstance(adapter, ConfigAdapter)
    assert adapter.name == "ssh"

    out = adapter.run("uptime")
    assert out.ok
    assert out.stdout == "ok\n"
    assert adapter.check_run("uname -a") == "ok\n"
    assert executor.commands == ["uptime", "uname -a"]

    failing = CommandConfigAdapter(
        "serial",
        _FakeExecutor(CommandOutput(return_code=2, stdout="", stderr="permission denied")),
    )
    assert not failing.run("id").ok
    with pytest.raises(GwTestError, match="permission denied"):
        failing.check_run("id")


def test_command_config_adapter_rejects_empty_name() -> None:
    with pytest.raises(ValueError, match="non-empty"):
        CommandConfigAdapter("   ", _FakeExecutor(CommandOutput(0, "", "")))


@pytest.mark.parametrize(
    ("transport", "external_script", "expected_name", "expected_type"),
    [
        ("ssh", None, "ssh", SshDutCollector),
        ("serial", None, "serial", SerialDutCollector),
        ("external", Path("/tmp/collector.sh"), "external", ExternalScriptCollector),
        ("ssh", Path("/tmp/collector.sh"), "external", ExternalScriptCollector),
    ],
)
def test_from_debug_config_dispatches_existing_collectors(
    transport: str,
    external_script: Path | None,
    expected_name: str,
    expected_type: type[object],
) -> None:
    cfg = DebugConfig(transport=transport, external_collector=external_script)
    adapter = CommandConfigAdapter.from_debug_config(cfg)
    assert adapter.name == expected_name
    assert isinstance(adapter._executor, expected_type)


def test_from_debug_config_accepts_executor_override() -> None:
    cfg = DebugConfig(transport="ssh")
    fake = _FakeExecutor(CommandOutput(0, "override-ok", ""))
    adapter = CommandConfigAdapter.from_debug_config(cfg, executor=fake)
    assert adapter.name == "ssh"
    assert adapter.check_run("echo hi") == "override-ok"
