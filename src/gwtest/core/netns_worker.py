"""Persistent stdio JSON HTTP worker executed inside a Linux network namespace."""

from __future__ import annotations

import argparse
import base64
import json
from pathlib import Path
import sys
import time
from typing import Any, Optional, Sequence

import requests
import urllib3

_SRC_DIR = str(Path(__file__).resolve().parents[2])
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from gwtest.core.transport import StreamBody, build_keylog_session  # noqa: E402


def _handle_request(session: requests.Session, payload: dict[str, Any]) -> dict[str, Any]:
    method = str(payload["method"]).upper()
    url = str(payload["url"])
    headers = dict(payload.get("headers") or {})
    json_body = payload.get("json_body")
    raw_b64 = payload.get("raw_data_b64")
    raw_bytes = base64.b64decode(raw_b64) if isinstance(raw_b64, str) else None
    stream_spec = payload.get("stream_body")
    verify_tls = bool(payload.get("verify_tls", False))
    timeout_s = float(payload.get("timeout_s", 10.0))

    if not verify_tls:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    started = time.monotonic()
    try:
        if isinstance(stream_spec, dict):
            prefix = base64.b64decode(str(stream_spec.get("prefix_b64", "")))
            suffix = base64.b64decode(str(stream_spec.get("suffix_b64", "")))
            file_path = Path(str(stream_spec["file_path"]))
            stream_body = StreamBody(prefix=prefix, file_path=file_path, suffix=suffix)
            with stream_body.open_reader() as reader:
                resp = session.request(
                    method=method,
                    url=url,
                    data=reader,
                    headers=headers,
                    verify=verify_tls,
                    timeout=timeout_s,
                )
        else:
            resp = session.request(
                method=method,
                url=url,
                json=json_body if json_body is not None else None,
                data=raw_bytes,
                headers=headers,
                verify=verify_tls,
                timeout=timeout_s,
            )
        return {
            "ok": True,
            "status_code": resp.status_code,
            "text": resp.text,
            "raw_bytes_b64": base64.b64encode(resp.content).decode("ascii"),
            "headers": {k: v for k, v in resp.headers.items()},
            "elapsed_s": time.monotonic() - started,
        }
    except requests.RequestException as exc:
        return {
            "ok": False,
            "error": str(exc),
            "elapsed_s": time.monotonic() - started,
        }


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Process newline-delimited JSON HTTP requests on stdin until EOF."""
    parser = argparse.ArgumentParser(description="gwtest netns HTTP worker")
    parser.add_argument(
        "--ssl-keylog-file",
        default=None,
        help="Optional path to append per-session TLS secrets (SSLKEYLOGFILE format).",
    )
    args = parser.parse_args(argv)
    keylog_path = Path(args.ssl_keylog_file) if args.ssl_keylog_file else None

    with build_keylog_session(keylog_path) as session:
        for line in sys.stdin:
            stripped = line.strip()
            if not stripped:
                continue
            try:
                req = json.loads(stripped)
                if not isinstance(req, dict):
                    raise ValueError("Worker request must be a JSON object")
                resp = _handle_request(session, req)
            except Exception as exc:
                resp = {"ok": False, "error": f"Worker protocol error: {exc}", "elapsed_s": 0.0}
            sys.stdout.write(json.dumps(resp, ensure_ascii=True) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
