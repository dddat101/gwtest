"""Packet capture process runner, BPF auto-derivation, and interface resolution."""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import os
from pathlib import Path
import pwd
import shutil
import subprocess
import time
from typing import Any, Optional, Protocol
from urllib.parse import urlparse

from gwtest.core.exceptions import CaptureError


def derive_default_bpf(base_url: str) -> Optional[str]:
    """Derive a clean host/port BPF filter from the target API base URL."""
    raw = (base_url or "").strip()
    if not raw:
        return None
    parsed = urlparse(raw)
    host = parsed.hostname
    if not host:
        return None
    port = parsed.port
    if port is None:
        if parsed.scheme == "https":
            port = 443
        elif parsed.scheme == "http":
            port = 80
        else:
            return None
    try:
        ipaddress.ip_address(host)
        return f"host {host} and tcp port {port}"
    except ValueError:
        return f"tcp port {port}"


def resolve_default_interface(netns: Optional[str], base_url: str) -> str:
    """Resolve the default capture interface for client-side captures."""
    if netns:
        return "eth0"
    parsed = urlparse((base_url or "").strip())
    if parsed.hostname in {"127.0.0.1", "localhost", "::1"}:
        return "lo"
    return "any"


@dataclass
class RunningCapture:
    """Handle representing one running tcpdump process on a single vantage point."""

    point_name: str
    netns: Optional[str]
    interface: str
    bpf_filter: Optional[str]
    raw_pcap_path: Path
    pid: int
    uses_sudo: bool
    process: Any


class CaptureProcessRunner(Protocol):
    """Protocol abstracting tcpdump lifecycle for deterministic unit testing."""

    def start_capture(
        self,
        point_name: str,
        *,
        netns: Optional[str],
        interface: str,
        raw_pcap_path: Path,
        bpf_filter: Optional[str],
        snaplen: int,
        startup_wait_s: float,
    ) -> RunningCapture: ...

    def stop_capture(
        self,
        handle: RunningCapture,
        *,
        drain_wait_s: float,
        stop_timeout_s: float,
    ) -> None: ...


class SubprocessTcpdumpRunner:
    """Supervises tcpdump subprocesses (directly or inside Linux network namespaces)."""

    def __init__(
        self,
        *,
        tcpdump_bin: str = "tcpdump",
        euid_override: Optional[int] = None,
        username_override: Optional[str] = None,
    ) -> None:
        self._tcpdump_bin = tcpdump_bin
        self._euid_override = euid_override
        self._username_override = username_override

    def _effective_euid(self) -> int:
        if self._euid_override is not None:
            return self._euid_override
        return os.geteuid() if hasattr(os, "geteuid") else 0

    def _current_username(self) -> Optional[str]:
        if self._username_override is not None:
            return self._username_override
        try:
            return pwd.getpwuid(os.getuid()).pw_name
        except (AttributeError, KeyError):
            return None

    def build_tcpdump_argv(
        self,
        *,
        netns: Optional[str],
        interface: str,
        raw_pcap_path: Path,
        bpf_filter: Optional[str],
        snaplen: int = 0,
    ) -> list[str]:
        """Construct an injection-safe argv list for tcpdump execution."""
        uses_sudo = self._effective_euid() != 0
        argv: list[str] = []
        if uses_sudo:
            argv.extend(["sudo", "-n"])
        if netns:
            argv.extend(["ip", "netns", "exec", netns])
        argv.extend(
            [
                self._tcpdump_bin,
                "-ni",
                interface,
                "-s",
                str(snaplen),
                "-U",
                "--immediate-mode",
            ]
        )
        if uses_sudo:
            username = self._current_username()
            if username:
                argv.extend(["-Z", username])
        argv.extend(["-w", str(raw_pcap_path)])
        if bpf_filter:
            argv.append(bpf_filter)
        return argv

    def start_capture(
        self,
        point_name: str,
        *,
        netns: Optional[str],
        interface: str,
        raw_pcap_path: Path,
        bpf_filter: Optional[str],
        snaplen: int,
        startup_wait_s: float,
    ) -> RunningCapture:
        search_path = os.environ.get("PATH", "")
        if os.name == "posix":
            search_path = f"{search_path}{os.pathsep}/usr/sbin{os.pathsep}/sbin"
        if shutil.which(self._tcpdump_bin, path=search_path) is None:
            raise CaptureError(
                f"Capture binary '{self._tcpdump_bin}' not found in PATH; install tcpdump or disable --pcap"
            )

        raw_pcap_path.parent.mkdir(parents=True, exist_ok=True)
        uses_sudo = self._effective_euid() != 0
        argv = self.build_tcpdump_argv(
            netns=netns,
            interface=interface,
            raw_pcap_path=raw_pcap_path,
            bpf_filter=bpf_filter,
            snaplen=snaplen,
        )

        try:
            proc = subprocess.Popen(
                argv,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                text=True,
                start_new_session=True,
            )
        except OSError as exc:
            raise CaptureError(f"Failed to launch tcpdump for point '{point_name}': {exc}") from exc

        deadline = time.monotonic() + max(0.0, startup_wait_s)
        while True:
            rc = proc.poll()
            if rc is not None:
                stderr_out = ""
                if proc.stderr is not None:
                    try:
                        stderr_out = proc.stderr.read().strip()
                        proc.stderr.close()
                    except OSError:
                        stderr_out = ""
                detail = f": {stderr_out}" if stderr_out else ""
                raise CaptureError(
                    f"tcpdump exited early (rc={rc}) for point '{point_name}' "
                    f"(netns={netns or 'host'}, iface={interface}){detail}"
                )
            if raw_pcap_path.exists():
                break
            if time.monotonic() >= deadline:
                break
            time.sleep(0.025)

        return RunningCapture(
            point_name=point_name,
            netns=netns,
            interface=interface,
            bpf_filter=bpf_filter if bpf_filter else None,
            raw_pcap_path=raw_pcap_path,
            pid=proc.pid,
            uses_sudo=uses_sudo,
            process=proc,
        )

    def _signal_group(self, pid: int, sig: str, *, uses_sudo: bool) -> None:
        if uses_sudo:
            try:
                subprocess.run(
                    ["sudo", "-n", "kill", f"-{sig}", "--", f"-{pid}"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    check=False,
                    timeout=3.0,
                )
            except (OSError, subprocess.SubprocessError):
                pass
            return
        try:
            os.killpg(pid, 15 if sig == "TERM" else 9)
        except (OSError, ProcessLookupError):
            pass

    def stop_capture(
        self,
        handle: RunningCapture,
        *,
        drain_wait_s: float,
        stop_timeout_s: float,
    ) -> None:
        proc = handle.process
        if proc is None:
            return
        if drain_wait_s > 0:
            time.sleep(drain_wait_s)

        if proc.poll() is None:
            self._signal_group(handle.pid, "TERM", uses_sudo=handle.uses_sudo)
            try:
                proc.wait(timeout=max(0.1, stop_timeout_s))
            except subprocess.TimeoutExpired:
                self._signal_group(handle.pid, "KILL", uses_sudo=handle.uses_sudo)
                try:
                    proc.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    pass

        stderr_stream = getattr(proc, "stderr", None)
        if stderr_stream is not None:
            try:
                stderr_stream.close()
            except OSError:
                pass
