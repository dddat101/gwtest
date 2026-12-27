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
    SystemCliResource,
)
from gwtest.debug import ExternalScriptCollector, SerialDutCollector, SshDutCollector
from gwtest.mock import MockCliExecutor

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


def test_conftest_failure_triage_and_config_adapter_fixture_end_to_end(tmp_path: Path) -> None:
    import os
    import subprocess
    import sys

    repo_root = Path(__file__).resolve().parents[2]
    clean_env = {k: v for k, v in os.environ.items() if not k.startswith("GWTEST_")}

    collector_script = tmp_path / "fake_collector.sh"
    collector_script.write_text(
        '#!/usr/bin/env bash\necho "EXTERNAL_COLLECTOR_OK:$2"\n',
        encoding="utf-8",
    )

    conftest_shim = tmp_path / "conftest.py"
    conftest_shim.write_text(
        f"""
import importlib.util

_spec = importlib.util.spec_from_file_location("_gwtest_root_conftest", {str(repo_root / "tests" / "conftest.py")!r})
_mod = importlib.util.module_from_spec(_spec)
assert _spec.loader is not None
_spec.loader.exec_module(_mod)
for _name in dir(_mod):
    if not _name.startswith("__"):
        globals()[_name] = getattr(_mod, _name)
""",
        encoding="utf-8",
    )

    probe_suite = tmp_path / "test_triage_and_adapter_probe.py"
    probe_suite.write_text(
        """
import pytest


@pytest.mark.api
def test_call_phase_http_failure_writes_triage_bundle(api_client):
    api_client.gateway.get_login_auth_raw()
    raise AssertionError("simulated call-phase API failure")


@pytest.fixture()
def broken_setup_client(api_client):
    api_client.gateway.get_login_auth_raw()
    raise RuntimeError("simulated setup-phase failure after HTTP exchange")


@pytest.mark.api
def test_setup_phase_failure_writes_triage_bundle(broken_setup_client):
    assert broken_setup_client


def test_non_http_config_adapter_pass_and_fail_triage(config_adapter):
    out = config_adapter.check_run("uname -s")
    assert "EXTERNAL_COLLECTOR_OK:uname -s" in out
    raise AssertionError("simulated non-HTTP adapter test failure")
""",
        encoding="utf-8",
    )

    triage_dir = tmp_path / "triage_logs"
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            str(probe_suite),
            "-c",
            str(repo_root / "pyproject.toml"),
            "--dut-debug",
            "--dut-transport=external",
            f"--debug-collector={collector_script}",
            f"--debug-output-dir={triage_dir}",
            "-v",
        ],
        cwd=str(tmp_path),
        env=clean_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode != 0
    logs = sorted(triage_dir.glob("*.log"))
    assert len(logs) == 3, f"expected 3 triage logs, got {logs}\n{proc.stdout}\n{proc.stderr}"

    by_name = {p.name: p.read_text(encoding="utf-8") for p in logs}
    call_log = next(v for k, v in by_name.items() if "call_phase" in k)
    assert "=== HTTP TRACE (REDACTED) ===" in call_log
    assert "EXTERNAL_COLLECTOR_OK:" in call_log

    setup_log = next(v for k, v in by_name.items() if "setup_phase" in k)
    assert "simulated setup-phase failure after HTTP exchange" in setup_log
    assert "=== HTTP TRACE (REDACTED) ===" in setup_log

    adapter_log = next(v for k, v in by_name.items() if "non_http_config_adapter" in k)
    assert "simulated non-HTTP adapter test failure" in adapter_log
    assert "EXTERNAL_COLLECTOR_OK:" in adapter_log


def test_mock_cli_executor_edge_cases_and_system_cli_parse_errors() -> None:
    mock_cli = MockCliExecutor(initial_config={"hostname": "custom-gw"})
    assert mock_cli.snapshot_config()["hostname"] == "custom-gw"
    assert mock_cli.run_command("   ").return_code == 2
    assert mock_cli.run_command("echo 'unclosed").return_code == 2
    assert mock_cli.run_command("uname -z").return_code == 2
    assert mock_cli.run_command("gwcli").return_code == 2
    assert mock_cli.run_command("gwcli bogus").return_code == 2
    assert mock_cli.run_command("echo hello world").stdout == "hello world\n"
    assert "up 1 day" in mock_cli.run_command("uptime").stdout
    assert len(mock_cli.history) >= 7

    with pytest.raises(ValueError, match="non-empty"):
        mock_cli.register_command("   ", lambda _args: CommandOutput(0, "", ""))

    bad_adapter = CommandConfigAdapter(
        "fake-cli",
        _FakeExecutor(CommandOutput(0, "hostname=only-one-key\n", "")),
    )
    with pytest.raises(GwTestError, match="missing required keys"):
        SystemCliResource(bad_adapter).get_system_state()


def test_ssh_collector_posix_sh_pipeline_end_to_end_via_command_config_adapter(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Prove real SshDutCollector shell-breakout + exit-code extraction on POSIX sh."""
    cfg = DebugConfig(
        enabled=True,
        transport="ssh",
        host="127.0.0.1",
        user="root",
        netns=None,
        timeout_s=5.0,
    )
    collector = SshDutCollector(cfg)
    monkeypatch.setattr(collector, "build_argv", lambda remote_cmd=None: ["sh"])

    adapter = CommandConfigAdapter("ssh", collector)
    cli = SystemCliResource(adapter)
    assert cli.get_kernel_name() == "Linux"

    # Non-zero exit status from a real POSIX shell propagates via __gwtest_rc marker extraction.
    out = adapter.run("echo failing-step; (exit 42)")
    assert out.return_code == 42
    assert out.stdout == "failing-step"
    with pytest.raises(GwTestError, match="rc=42"):
        adapter.check_run("(exit 42)")
