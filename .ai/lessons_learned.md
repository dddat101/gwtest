# Runtime Lessons Learned & Anti-Patterns (`gwtest`)

This document tracks verified runtime traps, subtle embedded gateway behaviors, and pytest/Linux lifecycle pitfalls discovered and resolved in `gwtest`.

## Trap 1: `pytest_runtest_makereport` Skipping Failure Triage on Transitive Fixtures, `setup` Failures, and Non-HTTP Tests
- **Symptom:** Failing API tests or `config_adapter` tests complete without creating `artifacts/debug/*.log` bundles or attaching `gwtest HTTP trace` / `gwtest triage artifact` report sections, especially when login fails during fixture `setup`.
- **Root Cause:** `item.funcargs` only contains fixtures directly requested by the test function signature (and is incomplete when `setup` aborts mid-chain). Looking up `triage_manager` or `http_trace_recorder` solely via `item.funcargs.get(...)` misses transitive fixtures (e.g., `clean_ping_session -> authed_client -> http_trace_recorder`), and gating triage on non-empty HTTP traces skips `--dut-debug` collection for non-HTTP SSH/Serial tests.
- **Trigger:** Any test failing inside a setup fixture (such as `authed_client` login failure), any API test not listing `triage_manager` in its parameters, or any failing `config_adapter` test running with `--dut-debug`.
- **Resolution:** In `http_trace_recorder()` (`tests/conftest.py:406`), bind the recorder directly onto `request.node._gwtest_http_trace_recorder`; in `pytest_runtest_makereport()` (`tests/conftest.py:555`), handle `report.failed` across both `setup` and `call`, resolve `runtime_config` and `triage_manager` on demand via `_resolve_optional_fixture()` (`tests/conftest.py:541`), and emit triage bundles whenever `has_http_entries or collect_dut`. Verified by `test_conftest_failure_triage_and_config_adapter_fixture_end_to_end()` (`tests/unit/test_adapters.py:86`).

## Trap 2: Remote SSH/Serial Shell Breakout Wrapper Masking Non-Zero Command Exit Codes and Breaking on Trailing `;` / `#`
- **Symptom:** `CommandConfigAdapter.check_run()` (`src/gwtest/core/adapters.py:61`) and `DutProcessProbe.list_zombies()` (`src/gwtest/debug/process.py:90`) silently treat failing remote DUT commands as `return_code=0`, or fail with POSIX `sh` `syntax error near unexpected token ';;'` over UART.
- **Root Cause:** Embedded gateway CLIs often drop into an interactive vendor menu on login and require sending `sh` on stdin with start/end stdout markers. Emitting `echo "<END_MARKER>"` unconditionally after `remote_cmd` overwrites `$?` with `0`, and joining `{remote_cmd}; echo ...` on a single serial line breaks if `remote_cmd` ends with `;` or a `#` comment.
- **Trigger:** Executing failing commands or shell snippets with trailing `;` / `#` through `SshDutCollector.run_command()` (`src/gwtest/debug/ssh_collector.py:202`) or `SerialDutCollector.run_command()` (`src/gwtest/debug/serial_collector.py:162`).
- **Resolution:** Place `remote_cmd`, `__gwtest_rc=$?`, and `printf "%s:%s\n" "<END_MARKER>" "$__gwtest_rc"` on separate newline-delimited lines (`build_wrapped_payload()` (`src/gwtest/debug/ssh_collector.py:23`) and `SerialDutCollector.run_command()` (`src/gwtest/debug/serial_collector.py:199`)), wait for the newline-terminated end-marker line in `extract_marked_result()` (`src/gwtest/debug/ssh_collector.py:74`) so slow UART chunks cannot split `:rc`, and split literal marker quotes (`"__GWTEST_SER_END_""{token}__"`) so 80-column TTY command echo never false-matches before execution.

## Trap 3: `sudo env_reset` Stripping `SSHPASS` When Running SSH Inside a Linux Network Namespace
- **Symptom:** `SshDutCollector` password authentication fails with permission denied or prompts interactively when `connection.netns` / `debug.netns` is active (e.g., `ns-pc`) as a non-root user.
- **Root Cause:** Placing `sudo -n ip netns exec <ns>` *before* `sshpass -e ssh ...` causes `sudo`'s default `env_reset` policy to strip `SSHPASS` from the child environment before `sshpass` executes.
- **Trigger:** Non-root live execution with `debug.password` set and `debug.netns` enabled.
- **Resolution:** Place `sshpass -e` *outside* `sudo -n ip netns exec <ns> ssh ...` in `SshDutCollector.build_argv()` (`src/gwtest/debug/ssh_collector.py:153`) so `sshpass` reads `SSHPASS` in the unprivileged parent process and feeds the password over the pty across `sudo`. Verified by `test_ssh_collector_places_sshpass_before_sudo_netns_exec()` (`tests/unit/test_zombie_probe.py:115`).

## Trap 4: `tcpdump` Linux `TPACKET_V3` 1000ms Kernel Ring Timeout Dropping Packets on Sub-Second Tests
- **Symptom:** Fast API testcases completing in `< 1.0s` produce empty `.pcapng` files (`packet_count=0`) even though packets traversed the interface.
- **Root Cause:** Linux `libpcap` 1.10+ defaults to `TPACKET_V3` with a 1000ms kernel block retirement timer. Passing `-U` alone only flushes userspace `stdio` after `libpcap` delivers packets; if `SIGTERM` arrives within 1s, unretired kernel blocks are lost.
- **Trigger:** Running `--pcap=all` or `--pcap=marked` on fast sub-second auth or negative validation tests without `--immediate-mode`.
- **Resolution:** Always pass `--immediate-mode` alongside `-U` in `SubprocessTcpdumpRunner.build_tcpdump_argv()` (`src/gwtest/capture/runner.py:118`), plus expand `PATH` with `/usr/sbin:/sbin` during `shutil.which()` lookup (`src/gwtest/capture/runner.py:165`) on unprivileged Linux accounts.

## Trap 5: Ad-Hoc Live Mode Inheriting `mock.yaml` Targets and Short Timeouts
- **Symptom:** Running `pytest -m api --dut-url https://192.168.1.1` without `--profile` times out prematurely on async polling (`10.0s` mock timeout) or attempts to resolve mock-only hostnames (`gwtest.test`).
- **Root Cause:** Falling back to `config/profiles/mock.yaml` whenever `--profile` is omitted pollutes live ad-hoc runs with offline mock defaults.
- **Trigger:** Passing `--dut-url`, `GWTEST_BASE_URL`, or `--mode live` without `--profile`.
- **Resolution:** Detect `explicit_live_without_profile` in `load_runtime_config()` (`src/gwtest/core/config.py:216`) and start from `raw = {"mode": "live"}` with live polling defaults (`poll_interval_s=0.5`, `poll_timeout_s=30.0`, `netns="ns-pc"` on Linux).

## Trap 6: Long-Count / Sub-Second Interval Ping Deadlines & Response Field Casing Variants
- **Symptom:** High-count or isolated-lab unresolvable DNS ping tests exceed a static 30s poll deadline, or fail JSON Schema validation when a gateway returns `"IPAddressUsed"` instead of `"IpAddressUsed"`.
- **Root Cause:** Embedded `ping` implementations round sub-second intervals (`200ms`) up to `1.0s`, wait `-W 5` seconds on the final probe, and isolated WAN DNS resolution can take ~20s to fail; different gateway firmware builds also emit `"IPAddressUsed"`, `"IpAddressUsed"`, or `"ipAddressUsed"`.
- **Trigger:** `PingResource.run_until_complete()` (`src/gwtest/resources/service/diagnostics/ping.py:146`).
- **Resolution:** Compute dynamic deadlines via `compute_ping_poll_timeout()` (`src/gwtest/resources/service/diagnostics/ping.py:60`) (while preserving sub-second base timeouts for unit tests), and allow all three casings in both `schemas/service/diagnostics_ping_resp.json` and `extract_ip_address_used()` (`src/gwtest/resources/service/diagnostics/common.py:10`).

## Trap 7: Persistent `NetnsHttpProxy` Pipe Deadlock & Custom Token Header Leakage
- **Symptom:** Long test sessions over `NetnsHttpProxy` can hang if the worker emits >64 KiB of warnings to `stderr`, and gateways using non-default `connection.token_header` (e.g., `X-Custom-Session`) leak live tokens into failure triage logs.
- **Root Cause:** Leaving `proc.stderr` unread until `proc.stdout` hits EOF allows the OS pipe buffer to fill and block the worker; checking only a static `_SENSITIVE_KEYS` list misses user-configured token header names.
- **Trigger:** Long-running netns sessions or custom `--token-header` / `GWTEST_TOKEN_HEADER` configurations.
- **Resolution:** Drain `proc.stderr` continuously on a daemon thread (`_drain_stderr()` (`src/gwtest/core/transport.py:331`)) into `deque(maxlen=50)` and pass `extra_keys={self._config.token_header.lower()}` into `redact_sensitive()` (`src/gwtest/core/transport.py:43`) on every request.
