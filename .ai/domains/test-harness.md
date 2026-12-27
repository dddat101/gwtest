# Module: test-harness
**Source paths:** `tests/conftest.py tests/api tests/cli tests/unit`
**Last updated:** 2026-12-27
**Overall Status:** `[VERIFIED]`

## 1. Core Execution Flows (Call Graph)

- `[VERIFIED]` **CLI Option Registration & Session Log Teeing:**
  1. `pytest_addoption()` (`tests/conftest.py:33`) registers the `gwtest` option group (`--mode`, `--profile`, `--endpoints-file`, `--dut-url`, `--netns`, `--no-netns`, `--api-prefix`, `--token-header`, `--dut-*`, `--no-dut-debug`, `--trace-http`, `--debug-*`, `--ping-*`, `--pcap*`, and `-L` / `--gwtest-log`).
  2. `pytest_configure()` (`tests/conftest.py:239`) starts `SessionLogTee` when `--gwtest-log` is provided and wraps pytest's `terminalreporter` writer; `pytest_unconfigure()` (`tests/conftest.py:257`) restores the original writer and closes the log stream.
  3. `_extract_cli_overrides()` (`tests/conftest.py:268`) maps non-`None` pytest options into `runtime_config()` (`tests/conftest.py:324`) -> `load_runtime_config()`.

- `[VERIFIED]` **Session & Function Fixture Graph:**
  1. Session fixtures: `runtime_config()` (`tests/conftest.py:325`) -> `mock_server()` (`tests/conftest.py:331`) + `mock_cli_executor()` (`tests/conftest.py:364`) (both active only in offline mock mode) -> `effective_connection()` (`tests/conftest.py:341`) + `pcap_capture_manager()` (`tests/conftest.py:441`) + `triage_manager()` (`tests/conftest.py:358`) -> `config_adapter()` (`tests/conftest.py:372`) (wraps `mock_cli_executor` offline, or `triage_manager.resolve_collector()` in live/external mode) and `dut_process_probe()` (`tests/conftest.py:407`).
  2. Per-test fixtures: `system_cli()` (`tests/conftest.py:390`) (wraps `config_adapter` in `SystemCliResource` with mock state reset teardown); `http_trace_recorder()` (`tests/conftest.py:430`) attaches `_gwtest_http_trace_recorder` onto `request.node`; `test_pcap_capture()` (`tests/conftest.py:458`) starts/finishes per-test PCAP capture around `api_client()` (`tests/conftest.py:504`) and `authed_client()` (`tests/conftest.py:524`) (guaranteeing `logout()` on teardown) -> `clean_ping_session()` (`tests/conftest.py:552`) (guaranteeing pre/post `diagnostics_ping_stop()`).

- `[VERIFIED]` **Automatic Failure Triage & Trace Reporting (`pytest_runtest_makereport`):**
  1. `pytest_runtest_makereport()` (`tests/conftest.py:578`) records `_gwtest_capture_outcome` and `_gwtest_capture_duration` across both `setup` failures/skips and `call` executions so `test_pcap_capture()` retains failed-setup PCAPs under `--pcap=failed`.
  2. On passing `call` phases with `--trace-http`, appends and prints redacted HTTP traces.
  3. On `report.failed` in either `setup` or `call` (deduplicated by `_gwtest_triage_done`), retrieves `_gwtest_http_trace_recorder` from `item`, resolves `runtime_config` and `triage_manager` via `_resolve_optional_fixture()` (`tests/conftest.py:564`), and calls `FailureTriageManager.collect_failure_bundle()` whenever `has_http_entries or collect_dut` (supporting both REST failures and non-HTTP `config_adapter` failures).

## 2. Suite Organization

- **Template API Suites (`tests/api/`):**
  - `tests/api/gateway/test_auth.py`: `test_auth_challenge_login_and_logout_lifecycle()` (`tests/api/gateway/test_auth.py:12`), `test_auth_rejects_invalid_credentials()` (`tests/api/gateway/test_auth.py:34`), `test_protected_endpoint_rejects_missing_token()` (`tests/api/gateway/test_auth.py:49`).
  - `tests/api/service/test_diagnostics_ping.py`: `test_ping_reachable_ipv4_completes_with_valid_schema()` (`tests/api/service/test_diagnostics_ping.py:12`), `test_ping_unreachable_ipv4_reports_full_loss()` (`tests/api/service/test_diagnostics_ping.py:27`), `test_ping_unresolvable_hostname_reports_error_status_lines()` (`tests/api/service/test_diagnostics_ping.py:42`), `test_ping_rejects_invalid_parameters()` (`tests/api/service/test_diagnostics_ping.py:66`), `test_ping_stop_succeeds_idempotently()` (`tests/api/service/test_diagnostics_ping.py:76`).
- **Template CLI / SSH Suites (`tests/cli/`):**
  - `tests/cli/test_system_cli.py`: `test_cli_kernel_probe_returns_linux()` (`tests/cli/test_system_cli.py:27`), `test_cli_system_config_read_modify_and_restore()` (`tests/cli/test_system_cli.py:31`), `test_cli_rejects_invalid_config_values()` (`tests/cli/test_system_cli.py:66`), `test_cli_unknown_command_propagates_nonzero_exit_code()` (`tests/cli/test_system_cli.py:80`), `test_cli_custom_command_handler_extension_pattern()` (`tests/cli/test_system_cli.py:92`), `test_hybrid_rest_and_cli_verification_flow()` (`tests/cli/test_system_cli.py:113`).
- **Offline Hermetic Unit Suites (`tests/unit/`):**
  - `tests/unit/test_adapters.py`: `CommandConfigAdapter` unit checks + subprocess `pytest` end-to-end verification of `conftest.py` triage (`call`, `setup`, and non-HTTP `config_adapter`).
  - `tests/unit/test_capture.py`: PCAP config, BPF/interface helpers, `tcpdump` runner, `EditcapPackager`, manifest stem sanitization, and dual-client/setup-failure PCAP lifecycle.
  - `tests/unit/test_core.py`: `EndpointRegistry`, config precedence/validation, PBKDF2, `SchemaValidator`, custom `token_header` redaction, `NetnsHttpProxy`, `StreamBody`, `ExternalScriptCollector`, and `shlex.quote` triage safety.
  - `tests/unit/test_serial_collector.py`: UART login state machine and non-zero remote exit code propagation.
  - `tests/unit/test_session_log.py`: ANSI stripping and `-L` / `--gwtest-log` subprocess teeing from arbitrary working directories.
  - `tests/unit/test_zombie_probe.py`: `/proc` zombie scan against real kernel zombie child processes, `sshpass` netns argv ordering, `-B <iface>`, and SSH shell breakout exit-code parsing.

## 3. Key Symbol Coordinates

- `pytest_addoption()` (`tests/conftest.py:33`), `pytest_configure()` (`tests/conftest.py:238`), `pytest_unconfigure()` (`tests/conftest.py:257`), `_extract_cli_overrides()` (`tests/conftest.py:267`)
- `runtime_config()` (`tests/conftest.py:325`), `mock_server()` (`tests/conftest.py:331`), `effective_connection()` (`tests/conftest.py:341`), `ping_targets()` (`tests/conftest.py:352`), `triage_manager()` (`tests/conftest.py:358`), `mock_cli_executor()` (`tests/conftest.py:364`), `config_adapter()` (`tests/conftest.py:372`), `system_cli()` (`tests/conftest.py:389`), `dut_process_probe()` (`tests/conftest.py:407`), `http_trace_recorder()` (`tests/conftest.py:430`), `pcap_capture_manager()` (`tests/conftest.py:441`), `test_pcap_capture()` (`tests/conftest.py:458`), `api_client()` (`tests/conftest.py:504`), `authed_client()` (`tests/conftest.py:524`), `clean_ping_session()` (`tests/conftest.py:552`), `_resolve_optional_fixture()` (`tests/conftest.py:565`), `pytest_runtest_makereport()` (`tests/conftest.py:579`)

## 4. Runtime Verification & Untested Paths

- **Verified Evidence:**
  - In-tree full suite: `.venv/bin/pytest -v` -> `85 passed`.
  - Out-of-tree hermetic check from `/tmp` with ambient `GWTEST_MODE=live GWTEST_BASE_URL=https://192.0.2.99`: `<repo>/.venv/bin/pytest <repo>/tests/unit -q` -> `63 passed`.
- **Static / Hardware-Only Paths (`[STATIC]`):** `dut_process_probe()` (`tests/conftest.py:406`) live session skip guard against a physical DUT over SSH/Serial.
