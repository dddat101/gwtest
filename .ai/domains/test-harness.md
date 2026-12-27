# Module: test-harness
**Source paths:** `tests/conftest.py tests/api tests/unit`
**Last updated:** 2026-12-27
**Overall Status:** `[VERIFIED]`

## 1. Core Execution Flows (Call Graph)

- `[VERIFIED]` **CLI Option Registration & Session Log Teeing:**
  1. `pytest_addoption()` (`tests/conftest.py:32`) registers the `gwtest` option group (`--mode`, `--profile`, `--endpoints-file`, `--dut-url`, `--netns`, `--no-netns`, `--api-prefix`, `--token-header`, `--dut-*`, `--no-dut-debug`, `--trace-http`, `--debug-*`, `--ping-*`, `--pcap*`, and `-L` / `--gwtest-log`).
  2. `pytest_configure()` (`tests/conftest.py:238`) starts `SessionLogTee` when `--gwtest-log` is provided and wraps pytest's `terminalreporter` writer; `pytest_unconfigure()` (`tests/conftest.py:257`) restores the original writer and closes the log stream.
  3. `_extract_cli_overrides()` (`tests/conftest.py:267`) maps non-`None` pytest options into `runtime_config()` (`tests/conftest.py:324`) -> `load_runtime_config()`.

- `[VERIFIED]` **Session & Function Fixture Graph:**
  1. Session fixtures: `runtime_config()` (`tests/conftest.py:324`) -> `mock_server()` (`tests/conftest.py:330`) (starts `MockGatewayServer` only when `not runtime_config.is_live()`) -> `effective_connection()` (`tests/conftest.py:340`) + `pcap_capture_manager()` (`tests/conftest.py:417`) + `triage_manager()` (`tests/conftest.py:357`) -> `config_adapter()` (`tests/conftest.py:363`) and `dut_process_probe()` (`tests/conftest.py:383`).
  2. Per-test fixtures: `http_trace_recorder()` (`tests/conftest.py:406`) attaches `_gwtest_http_trace_recorder` onto `request.node`; `test_pcap_capture()` (`tests/conftest.py:434`) starts/finishes per-test PCAP capture around `api_client()` (`tests/conftest.py:480`) and `authed_client()` (`tests/conftest.py:500`) (guaranteeing `logout()` on teardown) -> `clean_ping_session()` (`tests/conftest.py:528`) (guaranteeing pre/post `diagnostics_ping_stop()`).

- `[VERIFIED]` **Automatic Failure Triage & Trace Reporting (`pytest_runtest_makereport`):**
  1. `pytest_runtest_makereport()` (`tests/conftest.py:555`) records `_gwtest_capture_outcome` and `_gwtest_capture_duration` across both `setup` failures/skips and `call` executions so `test_pcap_capture()` retains failed-setup PCAPs under `--pcap=failed`.
  2. On passing `call` phases with `--trace-http`, appends and prints redacted HTTP traces.
  3. On `report.failed` in either `setup` or `call` (deduplicated by `_gwtest_triage_done`), retrieves `_gwtest_http_trace_recorder` from `item`, resolves `runtime_config` and `triage_manager` via `_resolve_optional_fixture()` (`tests/conftest.py:541`), and calls `FailureTriageManager.collect_failure_bundle()` whenever `has_http_entries or collect_dut` (supporting both REST failures and non-HTTP `config_adapter` failures).

## 2. Suite Organization

- **Template API Suites (`tests/api/`):**
  - `tests/api/gateway/test_auth.py`: `test_auth_challenge_login_and_logout_lifecycle()` (`tests/api/gateway/test_auth.py:12`), `test_auth_rejects_invalid_credentials()` (`tests/api/gateway/test_auth.py:34`), `test_protected_endpoint_rejects_missing_token()` (`tests/api/gateway/test_auth.py:49`).
  - `tests/api/service/test_diagnostics_ping.py`: `test_ping_reachable_ipv4_completes_with_valid_schema()` (`tests/api/service/test_diagnostics_ping.py:12`), `test_ping_unreachable_ipv4_reports_full_loss()` (`tests/api/service/test_diagnostics_ping.py:27`), `test_ping_unresolvable_hostname_reports_error_status_lines()` (`tests/api/service/test_diagnostics_ping.py:42`), `test_ping_rejects_invalid_parameters()` (`tests/api/service/test_diagnostics_ping.py:66`), `test_ping_stop_succeeds_idempotently()` (`tests/api/service/test_diagnostics_ping.py:76`).
- **Offline Hermetic Unit Suites (`tests/unit/`):**
  - `tests/unit/test_adapters.py`: `CommandConfigAdapter` unit checks + subprocess `pytest` end-to-end verification of `conftest.py` triage (`call`, `setup`, and non-HTTP `config_adapter`).
  - `tests/unit/test_capture.py`: PCAP config, BPF/interface helpers, `tcpdump` runner, `EditcapPackager`, manifest stem sanitization, and dual-client/setup-failure PCAP lifecycle.
  - `tests/unit/test_core.py`: `EndpointRegistry`, config precedence/validation, PBKDF2, `SchemaValidator`, custom `token_header` redaction, `NetnsHttpProxy`, `StreamBody`, `ExternalScriptCollector`, and `shlex.quote` triage safety.
  - `tests/unit/test_serial_collector.py`: UART login state machine and non-zero remote exit code propagation.
  - `tests/unit/test_session_log.py`: ANSI stripping and `-L` / `--gwtest-log` subprocess teeing from arbitrary working directories.
  - `tests/unit/test_zombie_probe.py`: `/proc` zombie scan against real kernel zombie child processes, `sshpass` netns argv ordering, `-B <iface>`, and SSH shell breakout exit-code parsing.

## 3. Key Symbol Coordinates

- `pytest_addoption()` (`tests/conftest.py:32`), `pytest_configure()` (`tests/conftest.py:238`), `pytest_unconfigure()` (`tests/conftest.py:257`), `_extract_cli_overrides()` (`tests/conftest.py:267`)
- `runtime_config()` (`tests/conftest.py:324`), `mock_server()` (`tests/conftest.py:330`), `effective_connection()` (`tests/conftest.py:340`), `ping_targets()` (`tests/conftest.py:351`), `triage_manager()` (`tests/conftest.py:357`), `config_adapter()` (`tests/conftest.py:363`), `dut_process_probe()` (`tests/conftest.py:383`), `http_trace_recorder()` (`tests/conftest.py:406`), `pcap_capture_manager()` (`tests/conftest.py:417`), `test_pcap_capture()` (`tests/conftest.py:434`), `api_client()` (`tests/conftest.py:480`), `authed_client()` (`tests/conftest.py:500`), `clean_ping_session()` (`tests/conftest.py:528`), `_resolve_optional_fixture()` (`tests/conftest.py:541`), `pytest_runtest_makereport()` (`tests/conftest.py:555`)

## 4. Runtime Verification & Untested Paths

- **Verified Evidence (git `63255f9`):**
  - In-tree full suite: `.venv/bin/pytest -v` -> `74 passed in 7.72s`.
  - Out-of-tree hermetic check from `/tmp` with ambient `GWTEST_MODE=live GWTEST_BASE_URL=https://192.0.2.99`: `<repo>/.venv/bin/pytest <repo>/tests/unit -q` -> `61 passed in 8.31s`.
- **Static / Hardware-Only Paths (`[STATIC]`):** `dut_process_probe()` (`tests/conftest.py:383`) live session skip guard against a physical DUT over SSH/Serial.
