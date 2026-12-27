# Project Engineering & Architectural Conventions (`gwtest`)

This file defines cross-cutting architectural invariants, resource ownership rules, concurrency boundaries, security/redaction standards, error handling rules, and multi-transport scaling conventions for `gwtest`.

## 1. Declarative Routing, Contract Boundaries & Multi-Transport Extensibility

- **Zero Hardcoded HTTP URLs:** All REST API prefixes, routes, HTTP methods, authentication requirements, and JSON Schema bindings MUST be declared in `config/endpoints.yaml` and invoked via `ResourceClient.call()` (`src/gwtest/resources/base.py:33`) backed by `class EndpointRegistry` (`src/gwtest/core/endpoints.py:29`).
- **Endpoint Prefix Source of Truth:** `ConnectionConfig.api_prefix` (`src/gwtest/core/config.py:76`) defaults to `None` so `EndpointRegistry.from_yaml()` (`src/gwtest/core/endpoints.py:113`) inherits `api_prefix` from `config/endpoints.yaml` unless explicitly overridden via `--api-prefix`, `GWTEST_API_PREFIX`, or a profile's `connection.api_prefix`.
- **External Draft-7 JSON Schemas:** Request and response contracts MUST live as standalone JSON files under `schemas/<domain>/` and be validated via `SchemaValidator.validate()` (`src/gwtest/core/validator.py:46`) or `SchemaValidator.validate_error_envelope()` (`src/gwtest/core/validator.py:74`), never embedded as inline Python dicts.
- **Pluggable Non-HTTP Configuration Adapters:** Non-HTTP configuration and inspection flows (SSH, Serial, external scripts, or custom protocols such as NETCONF/CLI) MUST implement `class ConfigAdapter` (`src/gwtest/core/adapters.py:33`) or wrap a `class CommandExecutor` (`src/gwtest/core/adapters.py:26`) via `class CommandConfigAdapter` (`src/gwtest/core/adapters.py:44`). Do not import `gwtest.debug` at module top level inside `gwtest.core`; `CommandConfigAdapter.from_debug_config()` (`src/gwtest/core/adapters.py:73`) performs a local import of `FailureTriageManager` to prevent circular dependencies.
- **Horizontal Domain Symmetry:** New REST domains MUST be added symmetrically across four layers without creating empty unused stub packages:
  - `schemas/<domain>/` (Draft-7 request/response JSON Schemas)
  - `src/gwtest/resources/<domain>/` (domain facade + sub-resources inheriting `class ResourceClient` (`src/gwtest/resources/base.py:18`), mounted on `class GatewayClient` (`src/gwtest/client.py:21`))
  - `src/gwtest/mock/<domain>/` (thread-safe mock handlers registered in `class MockGatewayServer` (`src/gwtest/mock/server.py:22`))
  - `tests/api/<domain>/` (marked with `pytest.mark.api` and domain markers registered in `pyproject.toml`)

## 2. Data Modeling, Resource Ownership & Fixture Lifecycle

- **Immutable Value Objects:** Configuration bundles (`class RuntimeConfig` (`src/gwtest/core/config.py:156`), `class ConnectionConfig` (`src/gwtest/core/config.py:71`), `class PingTargetsConfig` (`src/gwtest/core/config.py:93`), `class DebugConfig` (`src/gwtest/core/config.py:104`), `class CaptureConfig` (`src/gwtest/core/config.py:138`)), transport payloads (`class ApiResponse` (`src/gwtest/core/transport.py:156`), `class StreamBody` (`src/gwtest/core/transport.py:65`), `class CommandOutput` (`src/gwtest/core/adapters.py:13`)), and domain models (`class PingRequest` (`src/gwtest/resources/service/diagnostics/ping.py:24`), `class PingResult` (`src/gwtest/resources/service/diagnostics/ping.py:47`), `class DebugArtifact` (`src/gwtest/debug/base.py:87`)) MUST use `@dataclass(frozen=True)`.
- **Transport & Subprocess Ownership:**
  - `class GatewayClient` (`src/gwtest/client.py:21`) owns `class HttpTransport` (`src/gwtest/core/transport.py:450`), which in turn owns a `requests.Session` (built via `build_keylog_session()` (`src/gwtest/core/transport.py:261`)) and an optional persistent `class NetnsHttpProxy` (`src/gwtest/core/transport.py:269`) child process.
  - Always use `GatewayClient` as a context manager or guarantee `GatewayClient.close()` (`src/gwtest/client.py:97`) in `finally` blocks so sockets, file readers (`class _StreamBodyReader` (`src/gwtest/core/transport.py:80`)), and `netns_worker.py` subprocesses terminate deterministically.
- **PCAP Process Group Ownership:** `class PcapCaptureManager` (`src/gwtest/capture/manager.py:124`) tracks active `tcpdump` subprocesses (`start_new_session=True`) in `self._active_handles` and registers a weakref `atexit` hook (`_cleanup_weak_manager()` (`src/gwtest/capture/manager.py:118`)) so `KeyboardInterrupt` or mid-setup crashes never leak orphan root `tcpdump` processes.
- **Pytest Fixture Scoping (`tests/conftest.py`):**
  - Session-scoped: `runtime_config()` (`tests/conftest.py:324`), `mock_server()` (`tests/conftest.py:330`), `effective_connection()` (`tests/conftest.py:340`), `triage_manager()` (`tests/conftest.py:357`), `config_adapter()` (`tests/conftest.py:363`), `dut_process_probe()` (`tests/conftest.py:383`), and `pcap_capture_manager()` (`tests/conftest.py:417`).
  - Function-scoped: `http_trace_recorder()` (`tests/conftest.py:406`) attaches itself to `request.node._gwtest_http_trace_recorder` so `pytest_runtest_makereport()` (`tests/conftest.py:555`) can persist HTTP traces even when a transitive fixture fails during `setup`; `test_pcap_capture()` (`tests/conftest.py:434`) wraps `api_client()` (`tests/conftest.py:480`) and `authed_client()` (`tests/conftest.py:500`) so full TLS handshakes and logout teardowns are captured before `tcpdump` stops.

## 3. Concurrency, Locking & Subprocess I/O Invariants

- **Single-Lock Component Serialization (No Nested Locks):** Components protect internal mutable state with private `threading.Lock` instances and MUST NOT acquire another component's lock while holding their own:
  - `class HttpTraceRecorder` (`src/gwtest/core/transport.py:182`): `self._lock` guards `self._entries` deque mutations and snapshots.
  - `class NetnsHttpProxy` (`src/gwtest/core/transport.py:269`): `self._lock` serializes worker startup (`_ensure_started_locked()` (`src/gwtest/core/transport.py:309`)), JSON-lines request/response IPC (`send()` (`src/gwtest/core/transport.py:350`)), and `_close_locked()` (`src/gwtest/core/transport.py:419`). A daemon thread (`_drain_stderr()` (`src/gwtest/core/transport.py:331`)) continuously drains `proc.stderr` into a bounded `deque(maxlen=50)` to prevent OS pipe buffer deadlocks.
  - `class AuthMockHandler` (`src/gwtest/mock/gateway/auth.py:13`) and `class PingMockHandler` (`src/gwtest/mock/service/diagnostics/ping.py:38`): `self._lock` guards challenge nonces, active token maps, and async mock job state across `ThreadingHTTPServer` worker threads.
- **Scoped TLS Keylogging:** Never mutate `os.environ["SSLKEYLOGFILE"]` inside test processes. Per-test TLS keylogging MUST go through `class _SslKeylogHttpAdapter` (`src/gwtest/core/transport.py:221`) (or `--ssl-keylog-file` passed to `src/gwtest/core/netns_worker.py:79`).

## 4. Configuration Precedence, Security & Sanitization

- **Strict Precedence Order:** `load_runtime_config()` (`src/gwtest/core/config.py:200`) resolves every setting in strict order: `CLI flags > GWTEST_* environment variables > Profile YAML > Built-in defaults`. Passing `--dut-url` or `GWTEST_BASE_URL` without `--profile` activates `explicit_live_without_profile` (`src/gwtest/core/config.py:216`) so `mock.yaml` targets and fast mock timeouts never leak into live runs.
- **Credential & Token Hygiene:**
  - Never pass passwords on subprocess CLI `argv`. `SshDutCollector.build_env()` (`src/gwtest/debug/ssh_collector.py:196`) injects `SSHPASS` via environment variables with `sshpass -e` placed *outside* `sudo -n ip netns exec` (`src/gwtest/debug/ssh_collector.py:160`).
  - `redact_sensitive()` (`src/gwtest/core/transport.py:43`) masks built-in credential keys plus any custom `ConnectionConfig.token_header` (`src/gwtest/core/transport.py:513`) before storing `HttpTraceEntry` records.
- **Shell Argument Safety on DUT Commands:** Never interpolate untrusted or user-configurable paths directly into remote shell command strings without `shlex.quote()` (see `build_ping_triage_command()` (`src/gwtest/debug/triage.py:8`)) and never run local subprocesses with `shell=True`.
- **Public Repository Sanitization:** All code, schemas, tests, commits, and documentation MUST remain 100% generic and free of vendor/client proper nouns, proprietary protocol identifiers, real lab credentials, or personal local filesystem paths.

## 5. Error Handling & Testing Standards

- **Typed Exception Hierarchy:** Framework errors inherit from `class GwTestError` (`src/gwtest/core/exceptions.py:6`): `ConfigError`, `EndpointNotFoundError`, `ApiAuthError`, `ApiSchemaError`, `ApiTimeoutError`, `DebugCollectorError`, and `CaptureError`. Never swallow invalid configuration or non-JSON schema inputs silently; `SchemaValidator.validate()` (`src/gwtest/core/validator.py:46`) raises `ApiSchemaError` when `instance` is `None` or non-mapping, and `CommandConfigAdapter.check_run()` (`src/gwtest/core/adapters.py:61`) raises `GwTestError` on non-zero remote exit codes.
- **Hermetic Unit Tests:** `@pytest.mark.unit` suites under `tests/unit/` MUST execute 100% offline regardless of current working directory or ambient `GWTEST_*` environment variables (always pass `environ={}` to `load_runtime_config()` in unit tests and strip `GWTEST_*` keys + set explicit `cwd` when spawning child `pytest` subprocesses).
