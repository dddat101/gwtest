"""Registry-driven local mock Gateway HTTP server for deterministic offline tests."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Mapping, Optional
from urllib.parse import parse_qsl, urlsplit

from gwtest.core import EndpointRegistry, RuntimeConfig, SchemaValidator

from .gateway import GatewayMockDomain
from .service import ServiceMockDomain

MockHandlerFn = Callable[
    [Mapping[str, Any], Mapping[str, str], Optional[str]],
    tuple[int, dict[str, object]],
]


class MockGatewayServer:
    """Routes HTTP requests via EndpointRegistry to modular domain mock handlers."""

    def __init__(
        self,
        runtime: RuntimeConfig,
        *,
        endpoints: Optional[EndpointRegistry] = None,
        validator: Optional[SchemaValidator] = None,
    ) -> None:
        self.runtime = runtime
        self.endpoints = endpoints or EndpointRegistry.from_yaml(
            runtime.endpoints_file,
            api_prefix_override=runtime.connection.api_prefix,
        )
        self.validator = validator or SchemaValidator(runtime.schemas_dir)
        self.gateway = GatewayMockDomain(
            username=runtime.connection.username,
            password=runtime.connection.password,
        )
        self.service = ServiceMockDomain(self.validator, runtime.targets)
        self._handlers: dict[str, MockHandlerFn] = {
            "gateway.login_auth": self.gateway.handle_login_auth,
            "gateway.login": self.gateway.handle_login,
            "gateway.logout": self.gateway.handle_logout,
            "service.diagnostics_ping": self.service.handle_diagnostics_ping,
            "service.diagnostics_ping_stop": self.service.handle_diagnostics_ping_stop,
        }
        self._server: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    def register_handler(self, endpoint_name: str, handler: MockHandlerFn) -> None:
        """Register or override a mock handler for a named endpoint."""
        self._handlers[endpoint_name] = handler

    @property
    def base_url(self) -> str:
        if self._server is None:
            raise RuntimeError("MockGatewayServer is not running")
        host, port = self._server.server_address[:2]
        return f"http://{host}:{port}"

    def _dispatch(
        self,
        method: str,
        path: str,
        body: Mapping[str, Any],
        token: Optional[str],
    ) -> tuple[int, dict[str, object]]:
        matched = self.endpoints.match(method, path)
        if matched is None:
            if self.endpoints.path_exists_for_other_method(path, method):
                return 400, {
                    "error": {
                        "code": 400,
                        "type": "method_not_allowed",
                        "message": "Method Not Allowed",
                    }
                }
            return 404, {"error": {"code": 404, "type": "no_uri", "message": "Not Found"}}

        spec, path_params = matched
        parsed_url = urlsplit(path)
        if parsed_url.query:
            seen_query_keys: set[str] = set()
            for qk, qv in parse_qsl(parsed_url.query, keep_blank_values=True):
                if qk in seen_query_keys:
                    path_params[f"!{qk}_duplicate"] = "1"
                seen_query_keys.add(qk)
                path_params[f"!{qk}"] = qv
        if spec.auth_required and not self.gateway.validate_token(token):
            return 401, {
                "error": {
                    "code": 401,
                    "type": "invalid_token",
                    "message": "Invalid token",
                }
            }

        handler = self._handlers.get(spec.name)
        if handler is None:
            return 501, {
                "error": {
                    "code": 501,
                    "type": "not_implemented",
                    "message": f"No mock handler registered for {spec.name}",
                }
            }
        return handler(body, path_params, token)

    def _build_http_handler(self) -> type[BaseHTTPRequestHandler]:
        server_ref = self
        token_header = self.runtime.connection.token_header

        class _RequestHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def _send_json(self, code: int, payload: Mapping[str, object]) -> None:
                encoded = json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                self.wfile.write(encoded)

            def _read_json(self) -> tuple[Optional[dict[str, Any]], bool]:
                raw_len = self.headers.get("Content-Length", "0")
                try:
                    length = int(raw_len)
                except ValueError:
                    return None, False
                raw = self.rfile.read(length) if length > 0 else b""
                if not raw.strip():
                    return {}, True
                try:
                    decoded = json.loads(raw.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    return None, False
                if not isinstance(decoded, dict):
                    return None, False
                return decoded, True

            def _handle_any(self, method: str) -> None:
                body: dict[str, Any] = {}
                if method in {"POST", "PUT", "PATCH"}:
                    parsed, ok = self._read_json()
                    if not ok or parsed is None:
                        self._send_json(
                            400,
                            {
                                "error": {
                                    "code": 400,
                                    "type": "invalid_json",
                                    "message": "The requested json is invalid",
                                }
                            },
                        )
                        return
                    body = parsed
                token = self.headers.get(token_header)
                code, resp = server_ref._dispatch(method, self.path, body, token)
                self._send_json(code, resp)

            def do_GET(self) -> None:
                self._handle_any("GET")

            def do_POST(self) -> None:
                self._handle_any("POST")

            def do_PUT(self) -> None:
                self._handle_any("PUT")

            def do_PATCH(self) -> None:
                self._handle_any("PATCH")

            def do_DELETE(self) -> None:
                self._handle_any("DELETE")

        return _RequestHandler

    def start(self) -> str:
        if self._server is not None:
            return self.base_url
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), self._build_http_handler())
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        self._thread.start()
        return self.base_url

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None

    def __enter__(self) -> MockGatewayServer:
        self.start()
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.stop()
