# Module: core
**Source paths:** `src/gwtest/client.py src/gwtest/core`
**Last updated:** 2026-12-27
**Overall Status:** `[VERIFIED]`

## 1. Core Execution Flows (Call Graph)

- `[VERIFIED]` **Configuration Resolution (`CLI > Env > YAML > Defaults`):**
  1. `load_runtime_config()` (`src/gwtest/core/config.py:200`) resolves the repository root via `default_project_root()` (`src/gwtest/core/config.py:19`) and detects `explicit_live_without_profile` (`src/gwtest/core/config.py:216`) when `--dut-url`, `GWTEST_BASE_URL`, or `mode=live` is supplied without `--profile`, avoiding mock defaults from `config/profiles/mock.yaml`.
  2. `_resolve_profile_path()` (`src/gwtest/core/config.py:183`) and `_load_yaml_file()` (`src/gwtest/core/config.py:172`) parse profile YAML sections (`connection`, `targets`, `debug`, `pcap`).
  3. `_pick()` (`src/gwtest/core/config.py:249`), `_parse_bool()` (`src/gwtest/core/config.py:24`), `_parse_float()` (`src/gwtest/core/config.py:46`), and `_parse_int()` (`src/gwtest/core/config.py:58`) enforce typed validation (raising `class ConfigError` (`src/gwtest/core/exceptions.py:10`)) and assemble frozen `class RuntimeConfig` (`src/gwtest/core/config.py:156`).

- `[VERIFIED]` **Facade Instantiation & Challenge-Response Authentication:**
  1. `GatewayClient.from_runtime_config()` (`src/gwtest/client.py:50`) loads `EndpointRegistry.from_yaml()` (`src/gwtest/core/endpoints.py:113`) (inheriting `api_prefix` from `config/endpoints.yaml` whenever `ConnectionConfig.api_prefix` is `None`), instantiates `class SchemaValidator` (`src/gwtest/core/validator.py:14`), and creates `class HttpTraceRecorder` (`src/gwtest/core/transport.py:182`).
  2. `class GatewayClient` (`src/gwtest/client.py:21`) wires `class HttpTransport` (`src/gwtest/core/transport.py:450`), default `class ChallengeResponseAuth` (`src/gwtest/core/auth.py:57`), and domain facades (`self.gateway`, `self.service`).
  3. `ChallengeResponseAuth.login()` (`src/gwtest/core/auth.py:96`) fetches a nonce via `fetch_challenge_salt()` (`src/gwtest/core/auth.py:83`) (`gateway.login_auth`), computes `base64(PBKDF2-HMAC-SHA512-hex)` in `derive_login_password()` (`src/gwtest/core/auth.py:18`), validates payloads with `SchemaValidator.validate()` (`src/gwtest/core/validator.py:46`), and stores `accessToken` for `auth_headers()` (`src/gwtest/core/auth.py:78`).

- `[VERIFIED]` **HTTP Execution, Scoped TLS Keylogging, Netns IPC & Trace Redaction:**
  1. `HttpTransport.request()` (`src/gwtest/core/transport.py:494`) resolves the target URL via `build_url()` (`src/gwtest/core/transport.py:490`), computes `Content-Length` for `class StreamBody` (`src/gwtest/core/transport.py:65`), and builds `extra_sensitive = {self._config.token_header.lower()}`.
  2. Direct host mode dispatches through `requests.Session` built by `build_keylog_session()` (`src/gwtest/core/transport.py:261`) with `class _SslKeylogHttpAdapter` (`src/gwtest/core/transport.py:221`) (recording TLS session keys without mutating `os.environ["SSLKEYLOGFILE"]`).
  3. Namespace mode (`ConnectionConfig.netns` set) serializes JSON-lines requests over `NetnsHttpProxy.send()` (`src/gwtest/core/transport.py:350`) to `main()` (`src/gwtest/core/netns_worker.py:79`) -> `_handle_request()` (`src/gwtest/core/netns_worker.py:23`), while `_drain_stderr()` (`src/gwtest/core/transport.py:331`) drains worker stderr on a daemon thread.
  4. Both success and transport-error paths mask credentials and custom token headers via `redact_sensitive()` (`src/gwtest/core/transport.py:43`), append `class HttpTraceEntry` (`src/gwtest/core/transport.py:170`) to `HttpTraceRecorder.record()` (`src/gwtest/core/transport.py:189`), and return frozen `class ApiResponse` (`src/gwtest/core/transport.py:156`).

- `[VERIFIED]` **Pluggable Non-HTTP Configuration Adapter Flow:**
  1. `CommandConfigAdapter.from_debug_config()` (`src/gwtest/core/adapters.py:73`) resolves SSH, Serial, external script, or custom `class CommandExecutor` (`src/gwtest/core/adapters.py:26`) instances without introducing top-level circular imports into `gwtest.core`.
  2. `CommandConfigAdapter.run()` (`src/gwtest/core/adapters.py:57`) returns `class CommandOutput` (`src/gwtest/core/adapters.py:13`), while `CommandConfigAdapter.check_run()` (`src/gwtest/core/adapters.py:61`) raises `class GwTestError` (`src/gwtest/core/exceptions.py:6`) on non-zero `return_code`.

## 2. Data Structures, Resource Ownership & Concurrency

- **Config & Models (Frozen Dataclasses):**
  - `class RuntimeConfig` (`src/gwtest/core/config.py:156`)
  - `class ConnectionConfig` (`src/gwtest/core/config.py:71`)
  - `class PingTargetsConfig` (`src/gwtest/core/config.py:93`)
  - `class DebugConfig` (`src/gwtest/core/config.py:104`)
  - `class CapturePointConfig` (`src/gwtest/core/config.py:128`)
  - `class CaptureConfig` (`src/gwtest/core/config.py:138`)
  - `class EndpointSpec` (`src/gwtest/core/endpoints.py:18`)
  - `class StreamBody` (`src/gwtest/core/transport.py:65`) & `class _StreamBodyReader` (`src/gwtest/core/transport.py:80`)
  - `class ApiResponse` (`src/gwtest/core/transport.py:156`) & `class HttpTraceEntry` (`src/gwtest/core/transport.py:170`)
  - `class CommandOutput` (`src/gwtest/core/adapters.py:13`)
- **Stateful Owners & Locks:**
  - `class GatewayClient` (`src/gwtest/client.py:21`): context-managed owner of `HttpTransport`; `GatewayClient.close()` (`src/gwtest/client.py:97`) closes transport and underlying proxy/session.
  - `class HttpTraceRecorder` (`src/gwtest/core/transport.py:182`): `self._lock` protects `deque(maxlen=max_entries)`.
  - `class NetnsHttpProxy` (`src/gwtest/core/transport.py:269`): `self._lock` serializes subprocess spawn, JSON-lines stdin/stdout IPC, and `_close_locked()` (`src/gwtest/core/transport.py:419`).
  - `class SessionLogTee` (`src/gwtest/core/logging_utils.py:78`) & `class TeeTextStream` (`src/gwtest/core/logging_utils.py:33`): wraps `sys.stdout`/`sys.stderr` and pytest terminal writer, stripping ANSI via `strip_ansi()` (`src/gwtest/core/logging_utils.py:15`) and restoring ownership under `sudo` via `_preserve_sudo_owner()` (`src/gwtest/core/logging_utils.py:20`).

## 3. Branching Points, Protocols & Error Hierarchy

- **Extension Protocols:**
  - `class AuthStrategy` (`src/gwtest/core/auth.py:38`)
  - `class CommandExecutor` (`src/gwtest/core/adapters.py:26`)
  - `class ConfigAdapter` (`src/gwtest/core/adapters.py:33`)
- **Exception Hierarchy (`src/gwtest/core/exceptions.py`):**
  - `class GwTestError` (`src/gwtest/core/exceptions.py:6`) -> `class ConfigError` (`src/gwtest/core/exceptions.py:10`), `class EndpointNotFoundError` (`src/gwtest/core/exceptions.py:14`), `class ApiAuthError` (`src/gwtest/core/exceptions.py:18`), `class ApiSchemaError` (`src/gwtest/core/exceptions.py:22`), `class ApiTimeoutError` (`src/gwtest/core/exceptions.py:26`), `class DebugCollectorError` (`src/gwtest/core/exceptions.py:30`), `class CaptureError` (`src/gwtest/core/exceptions.py:34`).
- **Key Branches:**
  - `ConnectionConfig.netns` non-empty on non-Linux -> raises `ConfigError` (`src/gwtest/core/config.py:293`).
  - `SchemaValidator.validate()` (`src/gwtest/core/validator.py:46`) -> raises `ApiSchemaError` when `instance` is `None` or not a `Mapping` (e.g., empty/HTML error body).
  - `_SslKeylogHttpAdapter.cert_verify()` (`src/gwtest/core/transport.py:248`) -> toggles `CERT_NONE` vs `CERT_REQUIRED` + `check_hostname` on the custom keylog `SSLContext` so `verify_tls=True` still rejects untrusted certificates.

## 4. Key Symbol Coordinates

- `class GatewayClient` (`src/gwtest/client.py:21`), `from_runtime_config()` (`src/gwtest/client.py:50`), `close()` (`src/gwtest/client.py:97`)
- `class CommandOutput` (`src/gwtest/core/adapters.py:13`), `class CommandExecutor` (`src/gwtest/core/adapters.py:26`), `class ConfigAdapter` (`src/gwtest/core/adapters.py:33`), `class CommandConfigAdapter` (`src/gwtest/core/adapters.py:44`), `check_run()` (`src/gwtest/core/adapters.py:61`), `from_debug_config()` (`src/gwtest/core/adapters.py:73`)
- `derive_login_password()` (`src/gwtest/core/auth.py:18`), `class AuthStrategy` (`src/gwtest/core/auth.py:38`), `class ChallengeResponseAuth` (`src/gwtest/core/auth.py:57`), `fetch_challenge_salt()` (`src/gwtest/core/auth.py:83`), `login()` (`src/gwtest/core/auth.py:96`), `logout()` (`src/gwtest/core/auth.py:124`)
- `default_project_root()` (`src/gwtest/core/config.py:19`), `load_runtime_config()` (`src/gwtest/core/config.py:200`)
- `class EndpointRegistry` (`src/gwtest/core/endpoints.py:29`), `resolve_path()` (`src/gwtest/core/endpoints.py:59`), `match()` (`src/gwtest/core/endpoints.py:80`), `path_exists_for_other_method()` (`src/gwtest/core/endpoints.py:92`), `from_yaml()` (`src/gwtest/core/endpoints.py:113`)
- `strip_ansi()` (`src/gwtest/core/logging_utils.py:15`), `class SessionLogTee` (`src/gwtest/core/logging_utils.py:78`)
- `_handle_request()` (`src/gwtest/core/netns_worker.py:23`), `main()` (`src/gwtest/core/netns_worker.py:79`)
- `redact_sensitive()` (`src/gwtest/core/transport.py:43`), `class StreamBody` (`src/gwtest/core/transport.py:65`), `class HttpTraceRecorder` (`src/gwtest/core/transport.py:182`), `build_keylog_session()` (`src/gwtest/core/transport.py:261`), `class NetnsHttpProxy` (`src/gwtest/core/transport.py:269`), `class HttpTransport` (`src/gwtest/core/transport.py:450`), `request()` (`src/gwtest/core/transport.py:494`)
- `class SchemaValidator` (`src/gwtest/core/validator.py:14`), `validate()` (`src/gwtest/core/validator.py:46`), `validate_error_envelope()` (`src/gwtest/core/validator.py:74`)

## 5. Runtime Verification & Untested Paths

- **Verified Evidence (git `63255f9`):** `.venv/bin/pytest -v` (Python 3.14.4, pytest 9.2.0 on Linux x86_64 -> `74 passed in 7.72s`) and out-of-tree `/tmp` execution with ambient `GWTEST_MODE=live GWTEST_BASE_URL=https://192.0.2.99` (`61 passed in 8.31s`), exercising config precedence, `EndpointRegistry`, PBKDF2 auth, `SchemaValidator`, `HttpTransport`, `NetnsHttpProxy` subprocess IPC roundtrip (`command_override`), TLS keylog adapter with self-signed TLS server (`verify_tls=False` and `verify_tls=True`), custom `token_header` redaction, `StreamBody`, `SessionLogTee`, and `CommandConfigAdapter`.
- **Static / Hardware-Only Paths (`[STATIC]`):** Real privileged `sudo -n ip netns exec ns-pc` invocation in `NetnsHttpProxy.build_worker_argv()` (`src/gwtest/core/transport.py:287`) requires a configured Linux network namespace and passwordless `sudo`.
