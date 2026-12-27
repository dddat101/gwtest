# Module: mock
**Source paths:** `src/gwtest/mock`
**Last updated:** 2026-12-27
**Overall Status:** `[VERIFIED]`

## 1. Core Execution Flows (Call Graph)

- `[VERIFIED]` **Ephemeral Server Lifecycle & Registry-Driven Dispatch:**
  1. `MockGatewayServer.start()` (`src/gwtest/mock/server.py:186`) binds a `ThreadingHTTPServer` to `("127.0.0.1", 0)` on a daemon thread using `_build_http_handler()` (`src/gwtest/mock/server.py:112`); `MockGatewayServer.stop()` (`src/gwtest/mock/server.py:198`) shuts down the socket and joins the server thread.
  2. `_RequestHandler._handle_any()` (`src/gwtest/mock/server.py:145`) handles `GET`, `POST`, `PUT`, `PATCH`, and `DELETE`, parsing JSON request bodies via `_read_json()` (`src/gwtest/mock/server.py:128`) (returning HTTP 400 `invalid_json` on malformed payloads) and reading the configured `RuntimeConfig.connection.token_header`.
  3. `MockGatewayServer._dispatch()` (`src/gwtest/mock/server.py:64`) matches method + path via `EndpointRegistry.match()`:
     - Unmatched path -> HTTP 400 `method_not_allowed` if `path_exists_for_other_method()` is true, else HTTP 404 `no_uri`.
     - `spec.auth_required` with invalid/missing token -> HTTP 401 `invalid_token` (`GatewayMockDomain.validate_token()` (`src/gwtest/mock/gateway/__init__.py:21`)).
     - Registered handler missing -> HTTP 501 `not_implemented`; otherwise invokes the handler registered in `self._handlers` (extensible at runtime via `MockGatewayServer.register_handler()` (`src/gwtest/mock/server.py:53`)).

- `[VERIFIED]` **Mock Challenge-Response Auth (`AuthMockHandler`):**
  1. `AuthMockHandler.handle_login_auth()` (`src/gwtest/mock/gateway/auth.py:42`) generates a fresh SHA-512 hex `web_key`.
  2. `AuthMockHandler.handle_login()` (`src/gwtest/mock/gateway/auth.py:53`) verifies `derive_login_password(expected_pwd, self._current_web_key)` under `self._lock`, issuing an active session token on match or HTTP 422 `login_fail` on mismatch.
  3. `AuthMockHandler.handle_logout()` (`src/gwtest/mock/gateway/auth.py:97`) revokes the token immediately.

- `[VERIFIED]` **Mock Async Ping State Machine (`PingMockHandler`):**
  1. `PingMockHandler.handle_diagnostics_ping()` (`src/gwtest/mock/service/diagnostics/ping.py:122`) validates requests against `service/diagnostics_ping_req.json` and parameter bounds (`count` 1..100, `interval` 200..60000, `size` 0..65500, `ipVersion` in `{"ipv4", "ipv6"}`, rejecting booleans disguised as ints via `error_400()` (`src/gwtest/mock/service/diagnostics/common.py:41`)).
  2. Under `self._lock`, first call with `class _MockPingParams` (`src/gwtest/mock/service/diagnostics/ping.py:16`) validates targets via `is_valid_diag_target()` (`src/gwtest/mock/service/diagnostics/common.py:35`), builds `class _MockPingJob` (`src/gwtest/mock/service/diagnostics/ping.py:25`) in `_build_job()` (`src/gwtest/mock/service/diagnostics/ping.py:53`), and returns `{"status": "Requested", ...}`.
  3. Subsequent polls with matching parameters return `"Requested"` while `time.monotonic() < job.finish_at`, then transition to `"Complete"` (simulating reachable replies, `100% packet loss` for `targets.ipv4_unreachable`, and `Error_CannotResolveHostName` for `.invalid` targets). `handle_diagnostics_ping_stop()` (`src/gwtest/mock/service/diagnostics/ping.py:222`) clears `_current_job`.

- `[VERIFIED]` **Offline Stateful Mock CLI Executor (`MockCliExecutor`):**
  1. `class MockCliExecutor` (`src/gwtest/mock/cli.py:22`) implements `CommandExecutor` (`run_command()` (`src/gwtest/mock/cli.py:131`)) under `self._lock`, simulating `uname`, `uptime`, `echo`, and a stateful `gwcli <show|get|set|reset>` management CLI with input validation (IPv4, hostname, boolean `ntp_enabled`) and non-zero exit codes (`2`, `22`, `127`).
  2. Callers can register/unregister custom CLI commands at runtime via `register_command()` (`src/gwtest/mock/cli.py:39`) / `unregister_command()` (`src/gwtest/mock/cli.py:44`), inspect recorded invocations via `history()` (`src/gwtest/mock/cli.py:61`), and isolate tests via `reset()` (`src/gwtest/mock/cli.py:49`).

## 2. Concurrency & State Ownership

- `class MockGatewayServer` (`src/gwtest/mock/server.py:22`): owns `ThreadingHTTPServer`, `class GatewayMockDomain` (`src/gwtest/mock/gateway/__init__.py:10`), and `class ServiceMockDomain` (`src/gwtest/mock/service/__init__.py:12`).
- `class AuthMockHandler` (`src/gwtest/mock/gateway/auth.py:13`): `self._lock` protects `_current_web_key` and `_active_tokens`.
- `class PingMockHandler` (`src/gwtest/mock/service/diagnostics/ping.py:38`): `self._lock` protects `_current_job`, `started_pings`, and `stop_calls`.
- `class MockCliExecutor` (`src/gwtest/mock/cli.py:22`): `self._lock` protects `_config`, `_history`, and `_custom_handlers`.

## 3. Key Symbol Coordinates

- `class MockGatewayServer` (`src/gwtest/mock/server.py:22`), `register_handler()` (`src/gwtest/mock/server.py:53`), `base_url()` (`src/gwtest/mock/server.py:58`), `_dispatch()` (`src/gwtest/mock/server.py:64`), `_build_http_handler()` (`src/gwtest/mock/server.py:112`), `start()` (`src/gwtest/mock/server.py:186`), `stop()` (`src/gwtest/mock/server.py:198`)
- `class GatewayMockDomain` (`src/gwtest/mock/gateway/__init__.py:10`), `class AuthMockHandler` (`src/gwtest/mock/gateway/auth.py:13`), `validate_token()` (`src/gwtest/mock/gateway/auth.py:32`), `handle_login_auth()` (`src/gwtest/mock/gateway/auth.py:42`), `handle_login()` (`src/gwtest/mock/gateway/auth.py:53`), `handle_logout()` (`src/gwtest/mock/gateway/auth.py:97`)
- `class ServiceMockDomain` (`src/gwtest/mock/service/__init__.py:12`), `is_valid_ipv4()` (`src/gwtest/mock/service/diagnostics/common.py:11`), `is_valid_ipv6()` (`src/gwtest/mock/service/diagnostics/common.py:19`), `is_valid_domain()` (`src/gwtest/mock/service/diagnostics/common.py:29`), `is_valid_diag_target()` (`src/gwtest/mock/service/diagnostics/common.py:35`), `error_400()` (`src/gwtest/mock/service/diagnostics/common.py:41`)
- `class PingMockHandler` (`src/gwtest/mock/service/diagnostics/ping.py:38`), `_build_job()` (`src/gwtest/mock/service/diagnostics/ping.py:53`), `handle_diagnostics_ping()` (`src/gwtest/mock/service/diagnostics/ping.py:122`), `handle_diagnostics_ping_stop()` (`src/gwtest/mock/service/diagnostics/ping.py:222`)
- `class MockCliExecutor` (`src/gwtest/mock/cli.py:22`), `register_command()` (`src/gwtest/mock/cli.py:37`), `unregister_command()` (`src/gwtest/mock/cli.py:44`), `reset()` (`src/gwtest/mock/cli.py:49`), `snapshot_config()` (`src/gwtest/mock/cli.py:55`), `run_command()` (`src/gwtest/mock/cli.py:131`)

## 4. Runtime Verification & Untested Paths

- **Verified Evidence:** All 13 template API tests (`tests/api/`), 9 template CLI/hybrid tests (`tests/cli/test_system_cli.py`), and unit tests (`test_core.py`, `test_adapters.py`) run against `MockGatewayServer` and `MockCliExecutor` (`85 passed`).
- **Untested Paths:** None (100% pure-Python in-process offline mock component).
