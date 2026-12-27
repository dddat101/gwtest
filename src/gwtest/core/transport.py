"""HTTP transport layer with monotonic timing and automatic redacted trace recording."""

from __future__ import annotations

import base64
import json
import os
import ssl
import subprocess
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass
import io
from pathlib import Path
from typing import AbstractSet, Any, BinaryIO, Mapping, Optional

import requests
import requests.adapters
import urllib3
import urllib3.util.ssl_

from .config import ConnectionConfig
from .exceptions import GwTestError

_SENSITIVE_KEYS = frozenset(
    {
        "password",
        "oldpassword",
        "newpassword",
        "accesstoken",
        "access-token",
        "authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "web_key",
    }
)


def redact_sensitive(
    value: Any,
    *,
    extra_keys: Optional[AbstractSet[str]] = None,
) -> Any:
    """Recursively mask credentials and session tokens before logging traces."""
    sensitive = _SENSITIVE_KEYS if not extra_keys else (_SENSITIVE_KEYS | {k.lower() for k in extra_keys})
    if isinstance(value, Mapping):
        sanitized: dict[str, Any] = {}
        for key, item in value.items():
            key_str = str(key)
            if key_str.lower() in sensitive:
                sanitized[key_str] = "<REDACTED>"
            else:
                sanitized[key_str] = redact_sensitive(item, extra_keys=sensitive)
        return sanitized
    if isinstance(value, list):
        return [redact_sensitive(item, extra_keys=sensitive) for item in value]
    return value


@dataclass(frozen=True)
class StreamBody:
    """Memory-bounded streaming HTTP request body combining prefix, file bytes, and suffix."""

    prefix: bytes
    file_path: Path
    suffix: bytes
    description: str = ""

    def total_length(self) -> int:
        return len(self.prefix) + self.file_path.stat().st_size + len(self.suffix)

    def open_reader(self) -> _StreamBodyReader:
        return _StreamBodyReader(self.prefix, self.file_path, self.suffix)


class _StreamBodyReader:
    """File-like reader with deterministic __len__ for Content-Length multipart uploads."""

    def __init__(self, prefix: bytes, file_path: Path, suffix: bytes) -> None:
        self._prefix = io.BytesIO(prefix)
        self._file: BinaryIO = file_path.open("rb")
        self._suffix = io.BytesIO(suffix)
        self._length = len(prefix) + file_path.stat().st_size + len(suffix)
        self._closed = False

    def __len__(self) -> int:
        return self._length

    def read(self, size: int = -1) -> bytes:
        if self._closed:
            return b""
        if size is None or size < 0:
            return self._prefix.read() + self._file.read() + self._suffix.read()
        chunks: list[bytes] = []
        remaining = size
        for stream in (self._prefix, self._file, self._suffix):
            if remaining <= 0:
                break
            chunk = stream.read(remaining)
            if chunk:
                chunks.append(chunk)
                remaining -= len(chunk)
        return b"".join(chunks)

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._prefix.close()
            self._file.close()
            self._suffix.close()

    def __enter__(self) -> _StreamBodyReader:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()


def _summarize_trace_body(
    json_body: Optional[Mapping[str, object]],
    raw_data: Optional[str | bytes],
    stream_body: Optional[StreamBody],
    *,
    extra_keys: Optional[AbstractSet[str]] = None,
) -> Any:
    """Build a bounded, redacted representation of a request body for HTTP trace logs."""
    if json_body is not None:
        return redact_sensitive(dict(json_body), extra_keys=extra_keys)
    if stream_body is not None:
        label = stream_body.description or stream_body.file_path.name
        try:
            size = stream_body.total_length()
        except OSError:
            size = -1
        return f"<stream body: {label} ({size} bytes)>"
    if raw_data is None:
        return None
    if isinstance(raw_data, bytes):
        if len(raw_data) > 512 or b"\x00" in raw_data:
            return f"<binary payload: {len(raw_data)} bytes>"
        try:
            text = raw_data.decode("utf-8")
        except UnicodeDecodeError:
            return f"<binary payload: {len(raw_data)} bytes>"
        return text
    if len(raw_data) > 1024:
        return f"{raw_data[:512]}... <truncated {len(raw_data)} chars>"
    return raw_data


@dataclass(frozen=True)
class ApiResponse:
    """Immutable HTTP response snapshot returned by HttpTransport."""

    status_code: int
    body: Optional[dict[str, Any]]
    raw_text: str
    headers: dict[str, str]
    elapsed_s: float
    method: str = ""
    url: str = ""
    raw_bytes: bytes = b""


@dataclass(frozen=True)
class HttpTraceEntry:
    """Sanitized single HTTP exchange captured for failure diagnostics."""

    method: str
    url: str
    req_headers: dict[str, str]
    req_body: Any
    status_code: int
    resp_body: Any
    elapsed_s: float


class HttpTraceRecorder:
    """Thread-safe ring buffer recording recent HTTP exchanges for triage."""

    def __init__(self, max_entries: int = 20) -> None:
        self._lock = threading.Lock()
        self._entries: deque[HttpTraceEntry] = deque(maxlen=max(1, max_entries))

    def record(self, entry: HttpTraceEntry) -> None:
        with self._lock:
            self._entries.append(entry)

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()

    def entries(self) -> tuple[HttpTraceEntry, ...]:
        with self._lock:
            return tuple(self._entries)

    def format_text(self) -> str:
        """Render recorded HTTP exchanges into a concise diagnostic report."""
        items = self.entries()
        if not items:
            return "<no HTTP exchanges recorded>"
        lines: list[str] = []
        for idx, item in enumerate(items, start=1):
            lines.append(
                f"[{idx}] {item.method} {item.url} -> HTTP {item.status_code} ({item.elapsed_s * 1000:.1f} ms)"
            )
            if item.req_headers:
                lines.append(f"    req_headers: {json.dumps(item.req_headers, sort_keys=True)}")
            if item.req_body is not None:
                lines.append(f"    req_body: {json.dumps(item.req_body, ensure_ascii=True)}")
            if item.resp_body is not None:
                resp_str = json.dumps(item.resp_body, ensure_ascii=True)
                lines.append(f"    resp_body: {resp_str[:800]}")
        return "\n".join(lines)


class _SslKeylogHttpAdapter(requests.adapters.HTTPAdapter):
    """Scoped HTTPS adapter recording TLS session keys without mutating os.environ."""

    def __init__(self, keylog_filename: str, **kwargs: Any) -> None:
        self._keylog_filename = keylog_filename
        super().__init__(**kwargs)

    def _build_ssl_context(self) -> ssl.SSLContext:
        ctx = urllib3.util.ssl_.create_urllib3_context(cert_reqs=ssl.CERT_NONE)
        ctx.check_hostname = False
        ctx.keylog_filename = self._keylog_filename
        return ctx

    def init_poolmanager(
        self,
        connections: int,
        maxsize: int,
        block: bool = requests.adapters.DEFAULT_POOLBLOCK,
        **pool_kwargs: Any,
    ) -> Any:
        pool_kwargs["ssl_context"] = self._build_ssl_context()
        return super().init_poolmanager(connections, maxsize, block=block, **pool_kwargs)

    def proxy_manager_for(self, proxy: str, **proxy_kwargs: Any) -> Any:
        proxy_kwargs["ssl_context"] = self._build_ssl_context()
        return super().proxy_manager_for(proxy, **proxy_kwargs)

    def cert_verify(self, conn: Any, url: str, verify: Any, cert: Any) -> None:
        super().cert_verify(conn, url, verify, cert)
        conn_kw = getattr(conn, "conn_kw", None)
        ssl_ctx = conn_kw.get("ssl_context") if isinstance(conn_kw, dict) else getattr(conn, "ssl_context", None)
        if ssl_ctx is not None:
            if not verify:
                ssl_ctx.check_hostname = False
                ssl_ctx.verify_mode = ssl.CERT_NONE
            else:
                ssl_ctx.verify_mode = ssl.CERT_REQUIRED
                ssl_ctx.check_hostname = True


def build_keylog_session(ssl_keylog_file: Optional[Path] = None) -> requests.Session:
    """Create a requests.Session optionally configured with scoped TLS keylogging."""
    session = requests.Session()
    if ssl_keylog_file is not None:
        session.mount("https://", _SslKeylogHttpAdapter(str(ssl_keylog_file)))
    return session


class NetnsHttpProxy:
    """Persistent subprocess bridge executing requests.Session inside a Linux network namespace."""

    def __init__(
        self,
        netns: str,
        *,
        ssl_keylog_file: Optional[Path] = None,
        command_override: Optional[list[str]] = None,
    ) -> None:
        self._netns = netns
        self._ssl_keylog_file = ssl_keylog_file
        self._command_override = list(command_override) if command_override is not None else None
        self._lock = threading.Lock()
        self._proc: Optional[subprocess.Popen[str]] = None
        self._stderr_lines: deque[str] = deque(maxlen=50)
        self._stderr_thread: Optional[threading.Thread] = None

    def build_worker_argv(self) -> list[str]:
        if self._command_override is not None:
            return list(self._command_override)
        worker_script = str(Path(__file__).resolve().with_name("netns_worker.py"))
        argv: list[str] = []
        if hasattr(os, "geteuid") and os.geteuid() != 0:
            argv.extend(["sudo", "-n"])
        argv.extend(["ip", "netns", "exec", self._netns, sys.executable, worker_script])
        if self._ssl_keylog_file is not None:
            argv.extend(["--ssl-keylog-file", str(self._ssl_keylog_file)])
        return argv

    def _build_worker_env(self) -> dict[str, str]:
        env = dict(os.environ)
        src_dir = str(Path(__file__).resolve().parents[2])
        existing = env.get("PYTHONPATH", "")
        parts = [p for p in existing.split(os.pathsep) if p]
        if src_dir not in parts:
            parts.insert(0, src_dir)
        env["PYTHONPATH"] = os.pathsep.join(parts)
        return env

    def _ensure_started_locked(self) -> subprocess.Popen[str]:
        if self._proc is not None and self._proc.poll() is None:
            return self._proc
        argv = self.build_worker_argv()
        env = self._build_worker_env()
        try:
            proc = subprocess.Popen(
                argv,
                env=env,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
            )
        except OSError as exc:
            raise GwTestError(
                f"Failed to launch netns HTTP worker for '{self._netns}': {exc}"
            ) from exc
        self._proc = proc
        self._stderr_lines.clear()

        def _drain_stderr(stream: Any, sink: deque[str]) -> None:
            try:
                for err_line in stream:
                    cleaned = err_line.rstrip()
                    if cleaned:
                        sink.append(cleaned)
            except (OSError, ValueError):
                pass

        if proc.stderr is not None:
            t = threading.Thread(
                target=_drain_stderr,
                args=(proc.stderr, self._stderr_lines),
                daemon=True,
            )
            t.start()
            self._stderr_thread = t
        return proc

    def send(
        self,
        *,
        method: str,
        url: str,
        headers: Mapping[str, str],
        json_body: Optional[Mapping[str, object]],
        raw_data: Optional[str | bytes],
        stream_body: Optional[StreamBody] = None,
        verify_tls: bool,
        timeout_s: float,
    ) -> dict[str, Any]:
        raw_b64: Optional[str] = None
        if raw_data is not None:
            raw_bytes = raw_data.encode("utf-8") if isinstance(raw_data, str) else raw_data
            raw_b64 = base64.b64encode(raw_bytes).decode("ascii")

        stream_spec: Optional[dict[str, str]] = None
        if stream_body is not None:
            stream_spec = {
                "prefix_b64": base64.b64encode(stream_body.prefix).decode("ascii"),
                "file_path": str(stream_body.file_path.resolve()),
                "suffix_b64": base64.b64encode(stream_body.suffix).decode("ascii"),
            }

        req_msg = {
            "method": method,
            "url": url,
            "headers": dict(headers),
            "json_body": dict(json_body) if json_body is not None else None,
            "raw_data_b64": raw_b64,
            "stream_body": stream_spec,
            "verify_tls": verify_tls,
            "timeout_s": timeout_s,
        }
        with self._lock:
            proc = self._ensure_started_locked()
            assert proc.stdin is not None and proc.stdout is not None
            try:
                proc.stdin.write(json.dumps(req_msg, ensure_ascii=True) + "\n")
                proc.stdin.flush()
                line = proc.stdout.readline()
            except OSError as exc:
                self._close_locked()
                raise GwTestError(
                    f"Netns HTTP worker I/O error in '{self._netns}': {exc}"
                ) from exc

            if not line:
                if self._stderr_thread is not None:
                    self._stderr_thread.join(timeout=0.5)
                stderr_out = "\n".join(self._stderr_lines).strip()
                self._close_locked()
                detail = f": {stderr_out}" if stderr_out else ""
                raise GwTestError(
                    f"Netns HTTP worker exited unexpectedly for '{self._netns}'{detail}"
                )

            try:
                decoded = json.loads(line)
            except json.JSONDecodeError as exc:
                self._close_locked()
                raise GwTestError(
                    f"Malformed response from netns HTTP worker in '{self._netns}': {exc}"
                ) from exc
            if not isinstance(decoded, dict):
                raise GwTestError("Unexpected non-object reply from netns HTTP worker")
            return decoded

    def _close_locked(self) -> None:
        proc = self._proc
        self._proc = None
        if proc is None:
            return
        try:
            if proc.stdin is not None:
                proc.stdin.close()
        except OSError:
            pass
        try:
            proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            proc.terminate()
            try:
                proc.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=1.0)
        for stream in (proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass

    def close(self) -> None:
        with self._lock:
            self._close_locked()


class HttpTransport:
    """Managed HTTP transport supporting direct host or Linux netns execution."""

    def __init__(
        self,
        config: ConnectionConfig,
        *,
        trace_recorder: Optional[HttpTraceRecorder] = None,
        netns_proxy: Optional[NetnsHttpProxy] = None,
        ssl_keylog_file: Optional[Path] = None,
    ) -> None:
        self._config = config
        self._ssl_keylog_file = ssl_keylog_file
        self._session = build_keylog_session(None if config.netns else ssl_keylog_file)
        self._trace = trace_recorder or HttpTraceRecorder()
        self._netns_proxy: Optional[NetnsHttpProxy] = (
            netns_proxy
            if netns_proxy is not None
            else (NetnsHttpProxy(config.netns, ssl_keylog_file=ssl_keylog_file) if config.netns else None)
        )
        if not config.verify_tls:
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    @property
    def config(self) -> ConnectionConfig:
        return self._config

    @property
    def trace(self) -> HttpTraceRecorder:
        return self._trace

    @property
    def ssl_keylog_file(self) -> Optional[Path]:
        return self._ssl_keylog_file

    def close(self) -> None:
        if self._netns_proxy is not None:
            self._netns_proxy.close()
        self._session.close()

    def build_url(self, path: str) -> str:
        clean_path = path if path.startswith("/") else f"/{path}"
        return f"{self._config.normalized_base_url()}{clean_path}"

    def request(
        self,
        method: str,
        path: str,
        *,
        json_body: Optional[Mapping[str, object]] = None,
        raw_data: Optional[str | bytes] = None,
        stream_body: Optional[StreamBody] = None,
        headers: Optional[Mapping[str, str]] = None,
        timeout_s: Optional[float] = None,
    ) -> ApiResponse:
        """Execute an HTTP request (direct or inside netns) and record a redacted exchange entry."""
        upper_method = method.upper()
        req_headers: dict[str, str] = {"Accept": "application/json"}
        if json_body is not None:
            req_headers["Content-Type"] = "application/json"
        if headers:
            req_headers.update(headers)
        if stream_body is not None:
            lower_keys = {k.lower() for k in req_headers}
            if "content-length" not in lower_keys and "transfer-encoding" not in lower_keys:
                req_headers["Content-Length"] = str(stream_body.total_length())

        url = self.build_url(path)
        effective_timeout = self._config.timeout_s if timeout_s is None else timeout_s
        extra_sensitive = (
            frozenset({self._config.token_header.lower()})
            if self._config.token_header
            else frozenset()
        )
        trace_req_body = _summarize_trace_body(
            json_body,
            raw_data,
            stream_body,
            extra_keys=extra_sensitive,
        )
        started = time.monotonic()

        if self._netns_proxy is not None:
            worker_resp = self._netns_proxy.send(
                method=upper_method,
                url=url,
                headers=req_headers,
                json_body=json_body,
                raw_data=raw_data,
                stream_body=stream_body,
                verify_tls=self._config.verify_tls,
                timeout_s=effective_timeout,
            )
            elapsed = float(worker_resp.get("elapsed_s", time.monotonic() - started))
            if not worker_resp.get("ok"):
                err_msg = str(worker_resp.get("error", "unknown netns transport error"))
                self._trace.record(
                    HttpTraceEntry(
                        method=upper_method,
                        url=url,
                        req_headers=redact_sensitive(req_headers, extra_keys=extra_sensitive),
                        req_body=trace_req_body,
                        status_code=0,
                        resp_body={"transport_error": err_msg, "netns": self._config.netns},
                        elapsed_s=elapsed,
                    )
                )
                raise GwTestError(f"HTTP {upper_method} {url} (netns={self._config.netns}) failed: {err_msg}")
            status_code = int(worker_resp["status_code"])
            resp_text = str(worker_resp.get("text", ""))
            raw_b64 = worker_resp.get("raw_bytes_b64")
            resp_bytes = (
                base64.b64decode(raw_b64)
                if isinstance(raw_b64, str)
                else resp_text.encode("utf-8", errors="replace")
            )
            resp_headers = {str(k): str(v) for k, v in (worker_resp.get("headers") or {}).items()}
        else:
            try:
                if stream_body is not None:
                    with stream_body.open_reader() as reader:
                        resp = self._session.request(
                            method=upper_method,
                            url=url,
                            data=reader,
                            headers=req_headers,
                            verify=self._config.verify_tls,
                            timeout=effective_timeout,
                        )
                else:
                    resp = self._session.request(
                        method=upper_method,
                        url=url,
                        json=dict(json_body) if json_body is not None else None,
                        data=raw_data,
                        headers=req_headers,
                        verify=self._config.verify_tls,
                        timeout=effective_timeout,
                    )
            except requests.RequestException as exc:
                elapsed = time.monotonic() - started
                self._trace.record(
                    HttpTraceEntry(
                        method=upper_method,
                        url=url,
                        req_headers=redact_sensitive(req_headers, extra_keys=extra_sensitive),
                        req_body=trace_req_body,
                        status_code=0,
                        resp_body={"transport_error": str(exc)},
                        elapsed_s=elapsed,
                    )
                )
                raise GwTestError(f"HTTP {upper_method} {url} failed: {exc}") from exc
            elapsed = time.monotonic() - started
            status_code = resp.status_code
            resp_text = resp.text
            resp_bytes = resp.content
            resp_headers = {k: v for k, v in resp.headers.items()}

        parsed_body: Optional[dict[str, Any]] = None
        if resp_text.strip():
            try:
                decoded = json.loads(resp_text)
                if isinstance(decoded, dict):
                    parsed_body = decoded
            except json.JSONDecodeError:
                parsed_body = None

        trace_resp_body: Any = (
            redact_sensitive(parsed_body, extra_keys=extra_sensitive)
            if parsed_body is not None
            else resp_text[:400]
        )
        self._trace.record(
            HttpTraceEntry(
                method=upper_method,
                url=url,
                req_headers=redact_sensitive(req_headers, extra_keys=extra_sensitive),
                req_body=trace_req_body,
                status_code=status_code,
                resp_body=trace_resp_body,
                elapsed_s=elapsed,
            )
        )

        return ApiResponse(
            status_code=status_code,
            body=parsed_body,
            raw_text=resp_text,
            headers=resp_headers,
            elapsed_s=elapsed,
            method=upper_method,
            url=url,
            raw_bytes=resp_bytes,
        )
