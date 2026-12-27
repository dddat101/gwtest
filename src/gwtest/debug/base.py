"""Failure triage manager combining HTTP traces with optional native DUT collectors."""

from __future__ import annotations

import os
import re
import subprocess
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Mapping, Optional, Protocol

from gwtest.core import DebugConfig, HttpTraceRecorder

from .serial_collector import SerialDutCollector
from .ssh_collector import CommandOutput, SshDutCollector
from .triage import triage_command_for_nodeid

_SAFE_FILE_RE = re.compile(r"[^A-Za-z0-9_.-]+")


class DutCommandCollector(Protocol):
    """Protocol implemented by SSH, Serial, and optional External collectors."""

    def run_command(self, remote_cmd: str) -> CommandOutput: ...


class ExternalScriptCollector:
    """Optional adapter allowing reuse of an external collector script via --debug-collector."""

    def __init__(self, config: DebugConfig) -> None:
        self._config = config

    def build_argv(self, remote_cmd: str) -> list[str]:
        if self._config.external_collector is None:
            raise ValueError("External debug collector path is not configured")
        argv: list[str] = [
            "bash",
            str(self._config.external_collector),
            "exec",
            remote_cmd,
            "--silent",
        ]
        if self._config.host:
            argv.extend(["-H", self._config.host])
        if self._config.user:
            argv.extend(["-u", self._config.user])
        if self._config.port:
            argv.extend(["-p", str(self._config.port)])
        if self._config.key_path:
            argv.extend(["-i", self._config.key_path])
        if self._config.netns:
            argv.extend(["-N", self._config.netns])
        if self._config.interface:
            argv.extend(["-I", self._config.interface])
        return argv

    def run_command(
        self,
        remote_cmd: str,
        *,
        base_env: Optional[Mapping[str, str]] = None,
    ) -> CommandOutput:
        script = self._config.external_collector
        if script is None or not script.is_file():
            return CommandOutput(127, "", f"External collector script not found: {script}")
        argv = self.build_argv(remote_cmd)
        env = dict(os.environ if base_env is None else base_env)
        if self._config.password:
            env["DUT_SSH_PASS"] = self._config.password
        try:
            proc = subprocess.run(
                argv,
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=self._config.timeout_s,
                check=False,
            )
            return CommandOutput(proc.returncode, proc.stdout, proc.stderr)
        except subprocess.TimeoutExpired as exc:
            out = (exc.stdout or "") if isinstance(exc.stdout, str) else ""
            return CommandOutput(124, out, f"External collector timed out after {self._config.timeout_s:.1f}s")
        except OSError as exc:
            return CommandOutput(126, "", f"External collector failed: {exc}")


@dataclass(frozen=True)
class DebugArtifact:
    """Recorded failure triage bundle containing HTTP trace and optional DUT snapshot."""

    test_name: str
    artifact_path: Path
    dut_captured: bool
    dut_return_code: int
    summary: str


class FailureTriageManager:
    """Persists HTTP traces on every test failure and optional DUT telemetry when enabled."""

    def __init__(
        self,
        config: DebugConfig,
        *,
        collector: Optional[DutCommandCollector] = None,
    ) -> None:
        self._config = config
        self._collector = collector

    @property
    def config(self) -> DebugConfig:
        return self._config

    def resolve_collector(self) -> DutCommandCollector:
        """Return the active DUT command collector (SSH, Serial, or External)."""
        return self._resolve_collector()

    def _resolve_collector(self) -> DutCommandCollector:
        if self._collector is not None:
            return self._collector
        if self._config.transport == "serial":
            return SerialDutCollector(self._config)
        if self._config.transport == "external" or self._config.external_collector is not None:
            return ExternalScriptCollector(self._config)
        return SshDutCollector(self._config)

    def collect_failure_bundle(
        self,
        test_name: str,
        *,
        trace_recorder: Optional[HttpTraceRecorder] = None,
        failure_text: str = "",
        collect_dut: Optional[bool] = None,
    ) -> DebugArtifact:
        """Write a self-contained failure artifact with redacted HTTP trace and optional DUT logs."""
        should_collect_dut = self._config.enabled if collect_dut is None else collect_dut
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        safe_name = _SAFE_FILE_RE.sub("_", test_name).strip("_") or "test_failure"
        out_dir = self._config.output_dir
        out_dir.mkdir(parents=True, exist_ok=True)
        artifact_path = out_dir / f"{safe_name}_{ts}.log"

        sections: list[str] = [
            f"test_name: {test_name}",
            f"captured_utc: {ts}",
        ]
        if failure_text:
            sections.append(f"\n=== FAILURE SUMMARY ===\n{failure_text.strip()}")
        if trace_recorder is not None:
            sections.append(f"\n=== HTTP TRACE (REDACTED) ===\n{trace_recorder.format_text()}")

        dut_captured = False
        dut_rc = 0
        if should_collect_dut:
            cmd = triage_command_for_nodeid(
                test_name,
                ping_result_file=self._config.ping_result_file,
            )
            result = self._resolve_collector().run_command(cmd)
            dut_rc = result.return_code
            dut_captured = dut_rc == 0
            sections.append(f"\n=== DUT COLLECTOR ({self._config.transport}, rc={dut_rc}) ===")
            if result.stdout:
                sections.append(result.stdout.strip())
            if result.stderr:
                sections.append(f"--- stderr ---\n{result.stderr.strip()}")

        artifact_path.write_text("\n".join(sections) + "\n", encoding="utf-8")
        if should_collect_dut:
            summary = (
                f"Saved HTTP trace + DUT diagnostics (transport={self._config.transport}, rc={dut_rc}) "
                f"-> {artifact_path}"
            )
        else:
            summary = f"Saved HTTP trace -> {artifact_path}"
        return DebugArtifact(
            test_name=test_name,
            artifact_path=artifact_path,
            dut_captured=dut_captured,
            dut_return_code=dut_rc,
            summary=summary,
        )
