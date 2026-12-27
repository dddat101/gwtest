"""Unit tests for SerialDutCollector UART authentication and prompt handling."""

from __future__ import annotations

import re
import types
from pathlib import Path
from typing import Any

import pytest

from gwtest import CommandConfigAdapter, GwTestError
from gwtest.core import DebugConfig, load_runtime_config
from gwtest.debug.serial_collector import SerialDutCollector

pytestmark = pytest.mark.unit


class _FakeSerialPort:
    def __init__(self, responder: Any) -> None:
        self._responder = responder
        self._rx = bytearray()
        self.writes: list[bytes] = []

    def __enter__(self) -> _FakeSerialPort:
        return self

    def __exit__(self, *args: object) -> None:
        return None

    def reset_input_buffer(self) -> None:
        self._rx.clear()

    @property
    def in_waiting(self) -> int:
        return len(self._rx)

    def write(self, data: bytes) -> int:
        self.writes.append(data)
        reply = self._responder(data.decode("utf-8", errors="replace"))
        if reply:
            self._rx.extend(reply.encode("utf-8"))
        return len(data)

    def read(self, size: int = 1) -> bytes:
        chunk = bytes(self._rx[:size])
        del self._rx[:size]
        return chunk


def _install_fake_serial(monkeypatch: pytest.MonkeyPatch, port: _FakeSerialPort) -> None:
    fake_mod = types.SimpleNamespace(Serial=lambda *args, **kwargs: port)
    monkeypatch.setitem(__import__("sys").modules, "serial", fake_mod)


def _echo_cmd_output(cmd_line: str, body: str, *, rc: int = 0) -> str:
    m_start = re.search(r'__GWTEST_SER_START_""([0-9a-f]+__)"', cmd_line)
    m_end = re.search(r'__GWTEST_SER_END_""([0-9a-f]+__)"', cmd_line)
    assert m_start and m_end
    start_marker = f"__GWTEST_SER_START_{m_start.group(1)}"
    end_marker = f"__GWTEST_SER_END_{m_end.group(1)}"
    return f"{cmd_line}\n{start_marker}\r\n{body}\r\n{end_marker}:{rc}\r\n# "


def test_serial_login_uses_dedicated_uart_credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    state = {"step": "banner"}

    def responder(data: str) -> str:
        if state["step"] == "banner":
            state["step"] = "user"
            return "\r\nLogin: "
        if state["step"] == "user":
            assert data == "uart-root\r"
            state["step"] = "pass"
            return "Password: "
        if state["step"] == "pass":
            assert data == "uart-secret\r"
            state["step"] = "cli"
            return "\r\n > "
        if state["step"] == "cli":
            assert data == "sh\r"
            state["step"] = "shell"
            return "# "
        return _echo_cmd_output(data, "hello-from-uart")

    port = _FakeSerialPort(responder)
    _install_fake_serial(monkeypatch, port)

    cfg = DebugConfig(
        enabled=True,
        transport="serial",
        user="ssh-user",
        password="ssh-password",
        serial_user="uart-root",
        serial_pass="uart-secret",
        timeout_s=5.0,
    )
    res = SerialDutCollector(cfg).run_command("echo ok")
    assert res.return_code == 0
    assert res.stdout == "hello-from-uart"


def test_serial_already_in_shell_skips_login_and_sh(monkeypatch: pytest.MonkeyPatch) -> None:
    state = {"step": "banner"}

    def responder(data: str) -> str:
        if state["step"] == "banner":
            state["step"] = "shell"
            return "\r\n# "
        return _echo_cmd_output(data, "already-shell")

    port = _FakeSerialPort(responder)
    _install_fake_serial(monkeypatch, port)

    cfg = DebugConfig(
        enabled=True,
        transport="serial",
        serial_user="uart-root",
        serial_pass="uart-secret",
        timeout_s=5.0,
    )
    res = SerialDutCollector(cfg).run_command("uname -a")
    assert res.return_code == 0
    assert res.stdout == "already-shell"
    assert b"sh\r" not in port.writes


def test_serial_login_incorrect_fails_fast(monkeypatch: pytest.MonkeyPatch) -> None:
    state = {"step": "banner"}

    def responder(data: str) -> str:
        if state["step"] == "banner":
            state["step"] = "user"
            return "\r\nLogin: "
        if state["step"] == "user":
            state["step"] = "pass"
            return "Password: "
        state["step"] = "failed"
        return "\r\nLogin incorrect. Try again.\r\nLogin: "

    port = _FakeSerialPort(responder)
    _install_fake_serial(monkeypatch, port)

    cfg = DebugConfig(
        enabled=True,
        transport="serial",
        serial_user="uart-root",
        serial_pass="wrong-pass",
        timeout_s=5.0,
    )
    res = SerialDutCollector(cfg).run_command("id")
    assert res.return_code == 4
    assert "Serial login failed" in res.stderr
    assert "uart-root" in res.stderr


def test_serial_missing_password_fails_fast(monkeypatch: pytest.MonkeyPatch) -> None:
    state = {"step": "banner"}

    def responder(data: str) -> str:
        if state["step"] == "banner":
            state["step"] = "user"
            return "\r\nLogin: "
        state["step"] = "pass"
        return "Password: "

    port = _FakeSerialPort(responder)
    _install_fake_serial(monkeypatch, port)

    cfg = DebugConfig(
        enabled=True,
        transport="serial",
        serial_user="uart-root",
        serial_pass=None,
        timeout_s=5.0,
    )
    res = SerialDutCollector(cfg).run_command("id")
    assert res.return_code == 4
    assert "serial_pass is empty" in res.stderr


def test_serial_recovers_from_password_prompt_after_probe_cr(monkeypatch: pytest.MonkeyPatch) -> None:
    state = {"step": "probe"}

    def responder(data: str) -> str:
        if state["step"] == "probe":
            assert data == "\r"
            state["step"] = "reset"
            return "\r\nPassword: "
        if state["step"] == "reset":
            assert data == "\r"
            state["step"] = "user"
            return "\r\nLogin incorrect. Try again.\r\nLogin: "
        if state["step"] == "user":
            assert data == "uart-root\r"
            state["step"] = "pass"
            return "Password: "
        if state["step"] == "pass":
            assert data == "uart-secret\r"
            state["step"] = "cli"
            return "\r\n > "
        if state["step"] == "cli":
            assert data == "sh\r"
            state["step"] = "shell"
            return "# "
        return _echo_cmd_output(data, "recovered-ok")

    port = _FakeSerialPort(responder)
    _install_fake_serial(monkeypatch, port)

    cfg = DebugConfig(
        enabled=True,
        transport="serial",
        serial_user="uart-root",
        serial_pass="uart-secret",
        timeout_s=5.0,
    )
    res = SerialDutCollector(cfg).run_command("cat /etc/build_time")
    assert res.return_code == 0
    assert res.stdout == "recovered-ok"


def test_config_loads_independent_serial_credentials(tmp_path: Path) -> None:
    profile_path = tmp_path / "dut_serial.yaml"
    profile_path.write_text(
        """
mode: live
connection:
  base_url: "https://192.0.2.1"
  username: "web-admin"
  password: "web-password"
debug:
  enabled: true
  transport: "serial"
  user: "ssh-user"
  password: "ssh-password"
  serial_dev: "/dev/ttyUSB9"
  serial_baud: 9600
  serial_user: "uart-user"
  serial_pass: "uart-password"
""",
        encoding="utf-8",
    )
    cfg = load_runtime_config(profile=str(profile_path), environ={}, cli_overrides={})
    assert cfg.debug.user == "ssh-user"
    assert cfg.debug.password == "ssh-password"
    assert cfg.debug.serial_dev == "/dev/ttyUSB9"
    assert cfg.debug.serial_baud == 9600
    assert cfg.debug.serial_user == "uart-user"
    assert cfg.debug.serial_pass == "uart-password"


def test_serial_nonzero_exit_code_propagates_to_command_config_adapter(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    state = {"step": "banner"}

    def responder(data: str) -> str:
        if state["step"] == "banner":
            state["step"] = "shell"
            return "\r\n# "
        assert "echo bad; # trailing comment\n" in data
        return _echo_cmd_output(data, "command-failed", rc=17)

    port = _FakeSerialPort(responder)
    _install_fake_serial(monkeypatch, port)

    cfg = DebugConfig(enabled=True, transport="serial", timeout_s=5.0)
    adapter = CommandConfigAdapter.from_debug_config(cfg)
    out = adapter.run("echo bad; # trailing comment")
    assert out.return_code == 17
    assert out.stdout == "command-failed"

    state["step"] = "banner"
    with pytest.raises(GwTestError, match="rc=17"):
        adapter.check_run("echo bad; # trailing comment")
