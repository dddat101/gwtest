# Module: resources
**Source paths:** `src/gwtest/resources`
**Last updated:** 2026-12-27
**Overall Status:** `[VERIFIED]`

## 1. Core Execution Flows (Call Graph)

- `[VERIFIED]` **Declarative Resource Invocation (`ResourceClient.call`):**
  1. `ResourceClient.call()` (`src/gwtest/resources/base.py:33`) looks up `EndpointSpec` from `EndpointRegistry.get()` and renders `{param}` templates via `EndpointRegistry.resolve_path()`.
  2. Appends URL-encoded `query_params`, merges `AuthStrategy.auth_headers()` when `authenticated` is enabled (defaulting to `spec.auth_required`), allows negative-testing overrides (`method_override`, `raw_data`, `authenticated=False`), and delegates execution to `HttpTransport.request()`.

- `[VERIFIED]` **Template Domain 1 — Gateway Authentication (`gateway.auth`):**
  1. `class GatewayResource` (`src/gwtest/resources/gateway/__init__.py:13`) composes `self.auth = AuthResource(...)` (`class AuthResource` (`src/gwtest/resources/gateway/auth.py:12`)) and exposes top-level convenience delegations (`login()`, `logout()`, `get_login_auth_raw()`, `login_raw()`).
  2. `AuthResource.login()` (`src/gwtest/resources/gateway/auth.py:23`) and `AuthResource.logout()` (`src/gwtest/resources/gateway/auth.py:31`) drive `AuthStrategy`, while `get_login_auth_raw()` (`src/gwtest/resources/gateway/auth.py:15`) and `login_raw()` (`src/gwtest/resources/gateway/auth.py:19`) expose raw `ApiResponse` calls for negative contract testing.

- `[VERIFIED]` **Template Domain 2 — Async Diagnostics Ping Polling (`service.diagnostics.ping`):**
  1. `class ServiceResource` (`src/gwtest/resources/service/__init__.py:21`) composes `class DiagnosticsResource` (`src/gwtest/resources/service/diagnostics/__init__.py:11`) -> `class PingResource` (`src/gwtest/resources/service/diagnostics/ping.py:93`).
  2. `PingResource.run_until_complete()` (`src/gwtest/resources/service/diagnostics/ping.py:146`) serializes `class PingRequest` (`src/gwtest/resources/service/diagnostics/ping.py:24`) via `to_payload()` (`src/gwtest/resources/service/diagnostics/ping.py:33`), computes an adaptive deadline via `compute_ping_poll_timeout()` (`src/gwtest/resources/service/diagnostics/ping.py:60`), and repeatedly posts identical parameters to `PingResource.execute()` (`src/gwtest/resources/service/diagnostics/ping.py:96`).
  3. Every HTTP 200 poll is validated against `schemas/service/diagnostics_ping_resp.json` via `PingResource.validate_response()` (`src/gwtest/resources/service/diagnostics/ping.py:134`) (requiring `"msg"` once `status == "Complete"`).
  4. When `status == "Complete"`, `extract_ip_address_used()` (`src/gwtest/resources/service/diagnostics/common.py:10`) and `extract_messages()` (`src/gwtest/resources/service/diagnostics/common.py:21`) normalize the payload into frozen `class PingResult` (`src/gwtest/resources/service/diagnostics/ping.py:47`); `status == "Requested"` sleeps until deadline or raises `ApiTimeoutError`.

- `[VERIFIED]` **Template Domain 3 — Transport-Agnostic CLI/SSH System Resource (`cli.system`):**
  1. `class SystemCliResource` (`src/gwtest/resources/cli/system.py:20`) wraps any `ConfigAdapter` (`mock-cli`, `ssh`, `serial`, or `external`), exposing `get_kernel_name()` (`src/gwtest/resources/cli/system.py:32`), `get_config()` (`src/gwtest/resources/cli/system.py:36`), `set_config()` (`src/gwtest/resources/cli/system.py:41`) (quoting arguments via `shlex.quote()`), `get_system_state()` (`src/gwtest/resources/cli/system.py:49`) returning frozen `class SystemConfigState` (`src/gwtest/resources/cli/system.py:11`), and `run_raw()` (`src/gwtest/resources/cli/system.py:28`).

## 2. Data Structures & Ownership

- `class ResourceClient` (`src/gwtest/resources/base.py:18`): stateless base holding borrowed references to `HttpTransport`, `EndpointRegistry`, `AuthStrategy`, and `SchemaValidator`.
- `class GatewayResource` (`src/gwtest/resources/gateway/__init__.py:13`) & `class AuthResource` (`src/gwtest/resources/gateway/auth.py:12`).
- `class ServiceResource` (`src/gwtest/resources/service/__init__.py:21`), `class DiagnosticsResource` (`src/gwtest/resources/service/diagnostics/__init__.py:11`), `class PingResource` (`src/gwtest/resources/service/diagnostics/ping.py:93`).
- `class PingRequest` (`src/gwtest/resources/service/diagnostics/ping.py:24`) & `class PingResult` (`src/gwtest/resources/service/diagnostics/ping.py:47`): frozen dataclasses.
- `class SystemConfigState` (`src/gwtest/resources/cli/system.py:12`) & `class SystemCliResource` (`src/gwtest/resources/cli/system.py:19`): typed CLI/SSH template resource wrapping `ConfigAdapter`.

## 3. Key Symbol Coordinates

- `class ResourceClient` (`src/gwtest/resources/base.py:18`), `call()` (`src/gwtest/resources/base.py:33`)
- `class GatewayResource` (`src/gwtest/resources/gateway/__init__.py:13`), `class AuthResource` (`src/gwtest/resources/gateway/auth.py:12`), `get_login_auth_raw()` (`src/gwtest/resources/gateway/auth.py:15`), `login_raw()` (`src/gwtest/resources/gateway/auth.py:19`), `login()` (`src/gwtest/resources/gateway/auth.py:23`), `logout()` (`src/gwtest/resources/gateway/auth.py:31`)
- `class ServiceResource` (`src/gwtest/resources/service/__init__.py:21`), `diagnostics_ping_stop()` (`src/gwtest/resources/service/__init__.py:34`), `run_ping_until_complete()` (`src/gwtest/resources/service/__init__.py:37`)
- `class DiagnosticsResource` (`src/gwtest/resources/service/diagnostics/__init__.py:11`), `extract_ip_address_used()` (`src/gwtest/resources/service/diagnostics/common.py:10`), `extract_messages()` (`src/gwtest/resources/service/diagnostics/common.py:21`)
- `class PingRequest` (`src/gwtest/resources/service/diagnostics/ping.py:24`), `to_payload()` (`src/gwtest/resources/service/diagnostics/ping.py:33`), `class PingResult` (`src/gwtest/resources/service/diagnostics/ping.py:47`), `compute_ping_poll_timeout()` (`src/gwtest/resources/service/diagnostics/ping.py:60`), `class PingResource` (`src/gwtest/resources/service/diagnostics/ping.py:93`), `execute()` (`src/gwtest/resources/service/diagnostics/ping.py:96`), `stop()` (`src/gwtest/resources/service/diagnostics/ping.py:118`), `validate_response()` (`src/gwtest/resources/service/diagnostics/ping.py:134`), `run_until_complete()` (`src/gwtest/resources/service/diagnostics/ping.py:146`)
- `class SystemConfigState` (`src/gwtest/resources/cli/system.py:12`), `class SystemCliResource` (`src/gwtest/resources/cli/system.py:19`), `run_raw()` (`src/gwtest/resources/cli/system.py:28`), `get_kernel_name()` (`src/gwtest/resources/cli/system.py:32`), `get_config()` (`src/gwtest/resources/cli/system.py:36`), `set_config()` (`src/gwtest/resources/cli/system.py:41`), `get_system_state()` (`src/gwtest/resources/cli/system.py:49`)

## 4. Runtime Verification & Untested Paths

- **Verified Evidence:** Verified end-to-end against `MockGatewayServer`, `MockCliExecutor`, and real POSIX `sh` via `SshDutCollector` in `tests/api/`, `tests/cli/test_system_cli.py`, `tests/unit/test_core.py`, and `tests/unit/test_adapters.py` (`85 passed`).
- **Static / Hardware-Only Paths (`[STATIC]`):** Live gateway firmware behavior under real WAN packet loss or real DNS latency depends on target hardware and profile settings (`config/profiles/dut.yaml.example`).
