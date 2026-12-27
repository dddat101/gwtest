"""Native pure-Python SSH DUT diagnostic collector (zero external repo dependencies)."""

from __future__ import annotations

import argparse
import os
import re
import secrets
import selectors
import shutil
import signal
import subprocess
import sys
import time
from typing import Mapping, Optional, Sequence

from gwtest.core import DebugConfig
from gwtest.core.adapters import CommandOutput

_DEFAULT_REMOTE_PATH = "/bin:/sbin:/usr/bin:/usr/sbin:/home/bin:/home/scripts:/opt/scripts:$PATH"


def build_wrapped_payload(
    remote_cmd: str,
    *,
    start_marker: str,
    end_marker: str,
) -> str:
    """Wrap a command in a POSIX shell breakout script preserving remote exit status."""
    return (
        "\n".join(
            [
                "sh",
                f"export PATH={_DEFAULT_REMOTE_PATH}",
                f'echo "{start_marker}"',
                remote_cmd,
                "__gwtest_rc=$?",
                f'printf "%s:%s\\n" "{end_marker}" "$__gwtest_rc"',
                "exit",
                "exit",
            ]
        )
        + "\n"
    )


def _is_start_marker_line(line: str, marker: str) -> bool:
    stripped = line.strip()
    if stripped == marker:
        return True
    if "echo " in stripped or "printf " in stripped or '""' in stripped:
        return False
    return marker in stripped


def _parse_end_marker_rc(line: str, end_marker: str) -> Optional[int]:
    """Return captured integer exit code if `line` is an executed end-marker line, else None."""
    stripped = line.strip()
    if not stripped or "echo " in stripped or "printf " in stripped or '""' in stripped:
        return None
    idx = stripped.find(end_marker)
    if idx == -1:
        return None
    tail = stripped[idx + len(end_marker) :].strip()
    if not tail:
        return 0
    if tail.startswith(":"):
        m = re.match(r"^:(-?\d+)\b", tail)
        if m is not None:
            return int(m.group(1))
    return None


def extract_marked_result(
    raw_stdout: str,
    *,
    start_marker: str,
    end_marker: str,
) -> Optional[tuple[str, int]]:
    """Extract (stdout, return_code) strictly between start_marker and end_marker lines."""
    normalized = raw_stdout.replace("\r", "")
    lines = normalized.split("\n")
    start_idx: Optional[int] = None
    for idx, line in enumerate(lines):
        if _is_start_marker_line(line, start_marker):
            start_idx = idx + 1
            break
    if start_idx is None:
        return None

    # Require a trailing newline (i.e. not the final unterminated chunk) when reading
    # streaming output so `:rc` after `end_marker` cannot be truncated mid-transmission.
    has_trailing_newline = raw_stdout.endswith(("\n", "\r"))
    remaining_lines = lines[start_idx:]
    last_idx = len(remaining_lines) - 1

    collected: list[str] = []
    for rel_idx, line in enumerate(remaining_lines):
        rc = _parse_end_marker_rc(line, end_marker)
        if rc is not None:
            if rel_idx == last_idx and not has_trailing_newline:
                return None
            return "\n".join(collected), rc
        collected.append(line)
    return None


def extract_marked_output(
    raw_stdout: str,
    *,
    start_marker: str,
    end_marker: str,
) -> Optional[str]:
    """Extract command output strictly between start_marker and end_marker lines."""
    # Accept unterminated final marker line for direct string unit tests when complete.
    probe = raw_stdout if raw_stdout.endswith(("\n", "\r")) else f"{raw_stdout}\n"
    parsed = extract_marked_result(probe, start_marker=start_marker, end_marker=end_marker)
    return parsed[0] if parsed is not None else None


def _terminate_proc(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.terminate()
        except OSError:
            return
    try:
        proc.wait(timeout=0.5)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            try:
                proc.kill()
            except OSError:
                return
        try:
            proc.wait(timeout=0.5)
        except (subprocess.TimeoutExpired, OSError):
            pass


class SshDutCollector:
    """Executes commands over OpenSSH without shell=True or CLI passwords."""

    def __init__(self, config: DebugConfig) -> None:
        self._config = config

    def build_argv(self, remote_cmd: Optional[str] = None) -> list[str]:
        """Construct discrete subprocess argument vector for SSH execution."""
        if not self._config.host:
            raise ValueError("SSH debug host is not configured")

        argv: list[str] = []
        use_sshpass = bool(self._config.password) and not self._config.key_path
        if use_sshpass:
            if shutil.which("sshpass") is None:
                raise FileNotFoundError("sshpass is required for SSH password authentication")
            # Keep sshpass outside `sudo -n ip netns exec` so sudo env_reset does not strip SSHPASS.
            argv.extend(["sshpass", "-e"])

        if self._config.netns:
            if hasattr(os, "geteuid") and os.geteuid() != 0:
                argv.extend(["sudo", "-n"])
            argv.extend(["ip", "netns", "exec", self._config.netns])

        argv.extend(
            [
                "ssh",
                "-o",
                "ConnectTimeout=5",
                "-o",
                "StrictHostKeyChecking=no",
                "-o",
                f"UserKnownHostsFile={os.devnull}",
                "-p",
                str(self._config.port),
            ]
        )
        if not use_sshpass:
            argv.extend(["-o", "BatchMode=yes"])
        if self._config.key_path:
            argv.extend(["-i", self._config.key_path])
        if self._config.interface:
            argv.extend(["-B", self._config.interface])

        argv.append(f"{self._config.user}@{self._config.host}")
        if remote_cmd is not None:
            argv.append(remote_cmd)
        return argv

    def build_env(self, base_env: Optional[Mapping[str, str]] = None) -> dict[str, str]:
        env = dict(os.environ if base_env is None else base_env)
        if self._config.password and not self._config.key_path:
            env["SSHPASS"] = self._config.password
        return env

    def run_command(
        self,
        remote_cmd: str,
        *,
        base_env: Optional[Mapping[str, str]] = None,
    ) -> CommandOutput:
        """Pipe a `sh`-wrapped command payload over SSH and extract delimited stdout and exit code."""
        try:
            argv = self.build_argv(None)
        except (ValueError, FileNotFoundError) as exc:
            return CommandOutput(return_code=127, stdout="", stderr=str(exc))

        token = secrets.token_hex(4)
        start_marker = f"__GWTEST_SSH_START_{token}__"
        end_marker = f"__GWTEST_SSH_END_{token}__"
        payload = build_wrapped_payload(
            remote_cmd,
            start_marker=start_marker,
            end_marker=end_marker,
        )

        env = self.build_env(base_env)
        try:
            proc = subprocess.Popen(
                argv,
                env=env,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,
            )
        except OSError as exc:
            return CommandOutput(return_code=126, stdout="", stderr=f"SSH execution failed: {exc}")

        stdout_chunks: list[bytes] = []
        stderr_chunks: list[bytes] = []
        extracted: Optional[tuple[str, int]] = None
        timed_out = False

        try:
            if proc.stdin is not None:
                try:
                    proc.stdin.write(payload.encode("utf-8"))
                    proc.stdin.flush()
                except BrokenPipeError:
                    pass
                finally:
                    try:
                        proc.stdin.close()
                    except OSError:
                        pass

            selector = selectors.DefaultSelector()
            try:
                if proc.stdout is not None:
                    selector.register(proc.stdout, selectors.EVENT_READ, data="stdout")
                if proc.stderr is not None:
                    selector.register(proc.stderr, selectors.EVENT_READ, data="stderr")

                deadline = time.monotonic() + self._config.timeout_s
                while selector.get_map():
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        timed_out = True
                        break
                    events = selector.select(timeout=min(0.2, remaining))
                    if not events:
                        if proc.poll() is not None:
                            break
                        continue
                    for key, _ in events:
                        stream = key.fileobj
                        fd = stream.fileno()
                        chunk = os.read(fd, 4096)
                        if not chunk:
                            selector.unregister(stream)
                            continue
                        if key.data == "stdout":
                            stdout_chunks.append(chunk)
                            so_far = b"".join(stdout_chunks).decode("utf-8", errors="replace")
                            extracted = extract_marked_result(
                                so_far,
                                start_marker=start_marker,
                                end_marker=end_marker,
                            )
                            if extracted is not None:
                                break
                        else:
                            stderr_chunks.append(chunk)
                    if extracted is not None:
                        break
            finally:
                selector.close()

            if extracted is not None:
                try:
                    proc.wait(timeout=0.5)
                except subprocess.TimeoutExpired:
                    _terminate_proc(proc)
                stderr_text = b"".join(stderr_chunks).decode("utf-8", errors="replace")
                out_body, remote_rc = extracted
                return CommandOutput(return_code=remote_rc, stdout=out_body, stderr=stderr_text)

            if timed_out:
                _terminate_proc(proc)
                stdout_text = b"".join(stdout_chunks).decode("utf-8", errors="replace")
                stderr_text = b"".join(stderr_chunks).decode("utf-8", errors="replace")
                out_tail = stdout_text.strip()[-300:]
                err_tail = stderr_text.strip()[-300:]
                details: list[str] = [f"SSH collector timed out after {self._config.timeout_s:.1f}s"]
                if err_tail:
                    details.append(f"stderr={err_tail!r}")
                if out_tail:
                    details.append(f"stdout={out_tail!r}")
                return CommandOutput(
                    return_code=124,
                    stdout=stdout_text,
                    stderr=" | ".join(details),
                )

            try:
                proc.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                _terminate_proc(proc)
        finally:
            _terminate_proc(proc)
            for pipe in (proc.stdout, proc.stderr):
                if pipe is not None:
                    try:
                        pipe.close()
                    except OSError:
                        pass

        stdout_text = b"".join(stdout_chunks).decode("utf-8", errors="replace")
        stderr_text = b"".join(stderr_chunks).decode("utf-8", errors="replace")
        rc = proc.returncode if proc.returncode is not None else 1
        if rc != 0:
            return CommandOutput(rc, stdout_text, stderr_text)

        probe = stdout_text if stdout_text.endswith(("\n", "\r")) else f"{stdout_text}\n"
        extracted = extract_marked_result(
            probe,
            start_marker=start_marker,
            end_marker=end_marker,
        )
        if extracted is None:
            return CommandOutput(
                return_code=65,
                stdout=stdout_text,
                stderr=(
                    f"DUT SSH response did not contain payload marker (len={len(stdout_text)}); "
                    "verify the remote CLI supports entering 'sh'."
                ),
            )
        out_body, remote_rc = extracted
        return CommandOutput(return_code=remote_rc, stdout=out_body, stderr=stderr_text)


def _build_cli_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m gwtest.debug.ssh_collector",
        description="Run a command on a Gateway DUT via SshDutCollector (with automatic sh breakout).",
    )
    parser.add_argument("-H", "--host", default=os.environ.get("GWTEST_DEBUG_HOST", "192.168.1.1"), help="DUT SSH host.")
    parser.add_argument("-p", "--port", type=int, default=int(os.environ.get("GWTEST_DEBUG_PORT", "22")), help="SSH port.")
    parser.add_argument("-u", "--user", default=os.environ.get("GWTEST_DEBUG_USER", "root"), help="SSH username.")
    parser.add_argument(
        "-P",
        "--password",
        default=os.environ.get("GWTEST_DEBUG_PASS") or os.environ.get("SSHPASS") or None,
        help="SSH password (or set GWTEST_DEBUG_PASS / SSHPASS env var).",
    )
    parser.add_argument("-i", "--key", default=os.environ.get("GWTEST_DEBUG_KEY") or None, help="SSH private key path.")
    parser.add_argument(
        "-I",
        "--interface",
        default=os.environ.get("GWTEST_DEBUG_IFACE") or None,
        help="Optional outbound interface passed to ssh -B.",
    )
    parser.add_argument(
        "-N",
        "--netns",
        default=os.environ.get("GWTEST_DEBUG_NETNS", "ns-pc"),
        help="Linux network namespace (default: ns-pc; pass '' to disable).",
    )
    parser.add_argument("-t", "--timeout", type=float, default=15.0, help="Command timeout in seconds.")
    parser.add_argument(
        "--no-netns",
        action="store_true",
        help="Connect from the host network stack instead of a network namespace.",
    )
    parser.add_argument("command", nargs="+", help="Remote shell command to execute on the DUT.")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = _build_cli_parser().parse_args(list(argv) if argv is not None else None)
    netns = None if args.no_netns or not str(args.netns).strip() else str(args.netns).strip()
    cfg = DebugConfig(
        enabled=True,
        transport="ssh",
        host=args.host,
        port=args.port,
        user=args.user,
        password=args.password,
        key_path=args.key,
        interface=args.interface,
        netns=netns,
        timeout_s=args.timeout,
    )
    result = SshDutCollector(cfg).run_command(" ".join(args.command))
    if result.stdout:
        sys.stdout.write(result.stdout if result.stdout.endswith("\n") else result.stdout + "\n")
    if result.return_code != 0 and result.stderr:
        sys.stderr.write(result.stderr if result.stderr.endswith("\n") else result.stderr + "\n")
    return result.return_code


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
