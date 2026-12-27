"""Thread-safe pytest session tee logger with ANSI stripping and sudo ownership preservation."""

from __future__ import annotations

import os
import re
import sys
import threading
from pathlib import Path
from typing import Any, Optional, TextIO

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")


def strip_ansi(text: str) -> str:
    """Strip ANSI CSI escape sequences from text for plain-text log files."""
    return _ANSI_ESCAPE_RE.sub("", text)


def _preserve_sudo_owner(path: Path) -> None:
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        return
    uid_raw = os.environ.get("SUDO_UID")
    gid_raw = os.environ.get("SUDO_GID")
    if not uid_raw or not gid_raw:
        return
    try:
        os.chown(path, int(uid_raw), int(gid_raw))
    except (OSError, ValueError):
        pass


class TeeTextStream:
    """Forwards text writes to a primary terminal stream and a shared plain-text log file."""

    def __init__(self, primary: TextIO, log_handle: TextIO, lock: threading.Lock) -> None:
        self._primary = primary
        self._log_handle = log_handle
        self._lock = lock

    @property
    def encoding(self) -> str:
        return getattr(self._primary, "encoding", "utf-8") or "utf-8"

    def write(self, data: str) -> int:
        if not data:
            return 0
        with self._lock:
            written = self._primary.write(data)
            if not self._log_handle.closed:
                self._log_handle.write(strip_ansi(data))
                self._log_handle.flush()
            return written

    def writelines(self, lines: Any) -> None:
        for line in lines:
            self.write(line)

    def flush(self) -> None:
        with self._lock:
            self._primary.flush()
            if not self._log_handle.closed:
                self._log_handle.flush()

    def isatty(self) -> bool:
        try:
            return bool(self._primary.isatty())
        except Exception:
            return False

    def fileno(self) -> int:
        return self._primary.fileno()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._primary, name)


class SessionLogTee:
    """Tees stdout, stderr, and pytest's terminal writer to a plain-text log file."""

    def __init__(self, log_path: Path, *, header: Optional[str] = None) -> None:
        self.log_path = log_path
        self._header = header
        self._lock = threading.Lock()
        self._handle: Optional[TextIO] = None
        self._orig_stdout: Optional[TextIO] = None
        self._orig_stderr: Optional[TextIO] = None
        self._stdout_tee: Optional[TeeTextStream] = None
        self._stderr_tee: Optional[TeeTextStream] = None

    def start(self) -> Path:
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        _preserve_sudo_owner(self.log_path.parent)
        self._handle = self.log_path.open("w", encoding="utf-8", buffering=1)
        try:
            os.chmod(self.log_path, 0o644)
        except OSError:
            pass
        _preserve_sudo_owner(self.log_path)

        if self._header is not None:
            self._handle.write(f"{self._header}\n")
            self._handle.flush()

        self._orig_stdout = sys.stdout
        self._orig_stderr = sys.stderr
        self._stdout_tee = TeeTextStream(self._orig_stdout, self._handle, self._lock)
        self._stderr_tee = TeeTextStream(self._orig_stderr, self._handle, self._lock)
        sys.stdout = self._stdout_tee
        sys.stderr = self._stderr_tee
        return self.log_path

    def wrap_stream(self, stream: TextIO) -> TeeTextStream:
        """Reuse stdout/stderr tee when identical to avoid duplicate writes."""
        if stream is self._orig_stdout and self._stdout_tee is not None:
            return self._stdout_tee
        if stream is self._orig_stderr and self._stderr_tee is not None:
            return self._stderr_tee
        assert self._handle is not None
        return TeeTextStream(stream, self._handle, self._lock)

    def stop(self) -> None:
        if self._orig_stdout is not None:
            sys.stdout = self._orig_stdout
            self._orig_stdout = None
        if self._orig_stderr is not None:
            sys.stderr = self._orig_stderr
            self._orig_stderr = None
        if self._handle is not None:
            try:
                self._handle.flush()
                self._handle.close()
            except OSError:
                pass
            self._handle = None
        try:
            os.chmod(self.log_path, 0o644)
        except OSError:
            pass
        _preserve_sudo_owner(self.log_path)
