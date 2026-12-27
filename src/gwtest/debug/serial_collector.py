"""Native pure-Python Serial console DUT diagnostic collector using pyserial."""

from __future__ import annotations

import re
import secrets
import time
from typing import Any, Optional

from gwtest.core import DebugConfig

from .ssh_collector import CommandOutput, extract_marked_result

_LOGIN_PROMPT_RE = re.compile(r"(?:^|[\r\n])\s*login\s*:\s*$", re.IGNORECASE)
_PASSWORD_PROMPT_RE = re.compile(r"(?:^|[\r\n])\s*password\s*:\s*$", re.IGNORECASE)
_LOGIN_FAILED_RE = re.compile(r"login incorrect|authentication failed|invalid login", re.IGNORECASE)
_CLI_PROMPT_RE = re.compile(r"(?:^|[\r\n])[^\r\n]*>\s*$")
_SHELL_PROMPT_RE = re.compile(r"(?:^|[\r\n])[^\r\n]*[#$]\s*$")


class SerialDutCollector:
    """Executes commands over a serial TTY without external scripts."""

    def __init__(self, config: DebugConfig) -> None:
        self._config = config

    def _read_until_complete_result(
        self,
        port: Any,
        *,
        start_marker: str,
        end_marker: str,
        deadline: float,
    ) -> tuple[str, Optional[tuple[str, int]]]:
        chunks: list[str] = []
        while time.monotonic() < deadline:
            waiting = getattr(port, "in_waiting", 0) or 1
            data = port.read(waiting)
            if data:
                chunks.append(data.decode("utf-8", errors="replace"))
                joined = "".join(chunks)
                parsed = extract_marked_result(
                    joined,
                    start_marker=start_marker,
                    end_marker=end_marker,
                )
                if parsed is not None:
                    return joined, parsed
            else:
                time.sleep(0.05)
        return "".join(chunks), None

    def _read_until_patterns(
        self,
        port: Any,
        patterns: dict[str, re.Pattern[str]],
        deadline: float,
    ) -> tuple[Optional[str], str]:
        chunks: list[str] = []
        while time.monotonic() < deadline:
            waiting = getattr(port, "in_waiting", 0) or 1
            data = port.read(waiting)
            if data:
                chunks.append(data.decode("utf-8", errors="replace"))
                joined = "".join(chunks)
                for name, pat in patterns.items():
                    if pat.search(joined):
                        return name, joined
            else:
                time.sleep(0.05)
        return None, "".join(chunks)

    def _ensure_logged_in(self, port: Any, deadline: float) -> tuple[Optional[CommandOutput], Optional[str]]:
        prompt_deadline = min(deadline, time.monotonic() + 3.0)
        port.write(b"\r")
        kind, banner = self._read_until_patterns(
            port,
            {
                "login": _LOGIN_PROMPT_RE,
                "password": _PASSWORD_PROMPT_RE,
                "shell": _SHELL_PROMPT_RE,
                "cli": _CLI_PROMPT_RE,
                "login_failed": _LOGIN_FAILED_RE,
            },
            prompt_deadline,
        )

        # If a previous session (or the probe CR at Login:) left us at Password:,
        # submit an empty password to return to a clean Login: prompt.
        if kind == "password":
            port.write(b"\r")
            kind, banner = self._read_until_patterns(
                port,
                {
                    "login": _LOGIN_PROMPT_RE,
                    "shell": _SHELL_PROMPT_RE,
                    "cli": _CLI_PROMPT_RE,
                },
                min(deadline, time.monotonic() + 5.0),
            )
        elif kind == "login_failed":
            kind, banner = self._read_until_patterns(
                port,
                {"login": _LOGIN_PROMPT_RE},
                min(deadline, time.monotonic() + 5.0),
            )

        if kind == "login":
            port.write(f"{self._config.serial_user}\r".encode("utf-8"))
            kind, prompt_text = self._read_until_patterns(
                port,
                {
                    "password": _PASSWORD_PROMPT_RE,
                    "shell": _SHELL_PROMPT_RE,
                    "cli": _CLI_PROMPT_RE,
                    "login_failed": _LOGIN_FAILED_RE,
                },
                min(deadline, time.monotonic() + 5.0),
            )
            if kind == "password":
                if self._config.serial_pass is None:
                    return (
                        CommandOutput(
                            return_code=4,
                            stdout=prompt_text.strip(),
                            stderr=(
                                f"Serial login requires a password for user "
                                f"'{self._config.serial_user}', but debug.serial_pass is empty"
                            ),
                        ),
                        None,
                    )
                port.write(f"{self._config.serial_pass}\r".encode("utf-8"))
                kind, after_login = self._read_until_patterns(
                    port,
                    {
                        "login_failed": _LOGIN_FAILED_RE,
                        "shell": _SHELL_PROMPT_RE,
                        "cli": _CLI_PROMPT_RE,
                    },
                    min(deadline, time.monotonic() + 5.0),
                )
                banner = after_login
            else:
                banner = prompt_text

        if kind == "login_failed":
            return (
                CommandOutput(
                    return_code=4,
                    stdout=banner.strip(),
                    stderr=(
                        f"Serial login failed for user '{self._config.serial_user}' "
                        f"on {self._config.serial_dev}"
                    ),
                ),
                None,
            )

        return None, kind

    def run_command(self, remote_cmd: str) -> CommandOutput:
        """Open serial device, handle optional login prompt, and capture stdout + exit code."""
        try:
            import serial  # type: ignore[import-untyped]
        except ImportError:
            return CommandOutput(
                return_code=127,
                stdout="",
                stderr="pyserial is not installed; install with 'pip install pyserial'",
            )

        deadline = time.monotonic() + self._config.timeout_s
        try:
            with serial.Serial(
                self._config.serial_dev,
                baudrate=self._config.serial_baud,
                timeout=0.25,
            ) as port:
                port.reset_input_buffer()
                err, prompt_kind = self._ensure_logged_in(port, deadline)
                if err is not None:
                    return err

                # Drop from embedded management CLI into POSIX sh if not already in a shell
                if prompt_kind != "shell":
                    port.write(b"sh\r")
                    self._read_until_patterns(
                        port,
                        {"shell": _SHELL_PROMPT_RE},
                        min(deadline, time.monotonic() + 2.0),
                    )

                token = secrets.token_hex(4)
                start_marker = f"__GWTEST_SER_START_{token}__"
                end_marker = f"__GWTEST_SER_END_{token}__"
                # Split markers across quoted fragments so an 80-column TTY echo wrap
                # can never match the literal start/end markers before execution, and
                # separate commands by newlines so trailing ';' or '#' comments are safe.
                wrapped = (
                    f'echo "__GWTEST_SER_START_""{token}__"\n'
                    f"{remote_cmd}\n"
                    "__gwtest_rc=$?\n"
                    f'printf "%s:%s\\n" "__GWTEST_SER_END_""{token}__" "$__gwtest_rc"\r'
                )
                port.write(wrapped.encode("utf-8"))
                raw_out, parsed = self._read_until_complete_result(
                    port,
                    start_marker=start_marker,
                    end_marker=end_marker,
                    deadline=deadline,
                )
                if parsed is None:
                    cleaned = raw_out.split(end_marker, 1)[0].strip()
                    return CommandOutput(
                        return_code=124,
                        stdout=cleaned,
                        stderr=f"Serial command timed out after {self._config.timeout_s:.1f}s",
                    )
                cleaned, remote_rc = parsed
                return CommandOutput(return_code=remote_rc, stdout=cleaned, stderr="")
        except OSError as exc:
            return CommandOutput(
                return_code=126,
                stdout="",
                stderr=f"Failed to open serial device {self._config.serial_dev}: {exc}",
            )
