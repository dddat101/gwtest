# Module: debug
**Source paths:** `src/gwtest/debug`
**Last updated:** 2026-12-27
**Overall Status:** `[VERIFIED]`

## 1. Core Execution Flows (Call Graph)

- `[VERIFIED]` **Failure Triage Bundle Collection:**
  1. `FailureTriageManager.collect_failure_bundle()` (`src/gwtest/debug/base.py:123`) formats a UTC-timestamped `.log` artifact under `DebugConfig.output_dir`, writing the test failure summary and optional redacted HTTP trace (`HttpTraceRecorder.format_text()`).
  2. When DUT collection is enabled (`collect_dut=True`), `triage_command_for_nodeid()` (`src/gwtest/debug/triage.py:46`) selects either `build_ping_triage_command()` (`src/gwtest/debug/triage.py:8`) (quoting `ping_result_file` with `shlex.quote()`) or `build_default_triage_command()` (`src/gwtest/debug/triage.py:36`).
  3. `FailureTriageManager.resolve_collector()` (`src/gwtest/debug/base.py:110`) dispatches to `class SerialDutCollector` (`src/gwtest/debug/serial_collector.py:21`), `class ExternalScriptCollector` (`src/gwtest/debug/base.py:22`), or default `class SshDutCollector` (`src/gwtest/debug/ssh_collector.py:147`), executes `run_command()`, appends stdout/stderr + return code to the artifact, and returns `class DebugArtifact` (`src/gwtest/debug/base.py:84`).

- `[VERIFIED]` **SSH Shell Breakout & Exit-Code Extraction:**
  1. `SshDutCollector.build_argv()` (`src/gwtest/debug/ssh_collector.py:153`) builds a `shell=False` command vector placing `sshpass -e` *before* `sudo -n ip netns exec <ns>` (preventing `sudo env_reset` from stripping `SSHPASS` set by `build_env()` (`src/gwtest/debug/ssh_collector.py:196`)) and forwards `-B <interface>` when `DebugConfig.interface` is configured.
  2. `build_wrapped_payload()` (`src/gwtest/debug/ssh_collector.py:23`) enters `sh`, emits `start_marker`, runs `remote_cmd`, captures `__gwtest_rc=$?`, and prints `<end_marker>:$__gwtest_rc`.
  3. `SshDutCollector.run_command()` (`src/gwtest/debug/ssh_collector.py:202`) multiplexes stdout/stderr via `selectors.DefaultSelector` and returns immediately once `extract_marked_result()` (`src/gwtest/debug/ssh_collector.py:74`) parses a newline-terminated `<end_marker>:<rc>` line (even if the remote vendor CLI ignores `exit`), terminating residual child groups via `_terminate_proc()` (`src/gwtest/debug/ssh_collector.py:121`).

- `[VERIFIED]` **Serial Console Login State Machine & Command Execution:**
  1. `SerialDutCollector._ensure_logged_in()` (`src/gwtest/debug/serial_collector.py:73`) probes the UART with `\r`, recovers from stale `Password:` prompts, authenticates using dedicated `serial_user` / `serial_pass`, and drops from vendor `>` menus into POSIX `sh`.
  2. `SerialDutCollector.run_command()` (`src/gwtest/debug/serial_collector.py:162`) writes newline-separated commands with split marker literals (`"__GWTEST_SER_END_""{token}__"`) so 80-column TTY echo wrapping cannot false-match, then reads via `_read_until_complete_result()` (`src/gwtest/debug/serial_collector.py:27`) until `extract_marked_result()` parses both stdout and integer exit status.

- `[VERIFIED]` **Read-Only `/proc` Zombie Process Detection:**
  1. `DutProcessProbe.list_zombies()` (`src/gwtest/debug/process.py:90`) runs `ZOMBIE_SCAN_COMMAND` (`src/gwtest/debug/process.py:14`) through any `CommandExecutor` (`DutCommandCollector` alias at `src/gwtest/debug/base.py:19`), raising `RuntimeError` if `return_code != 0`.
  2. `parse_zombie_snapshot()` (`src/gwtest/debug/process.py:47`) parses `pid|ppid|state|name` rows into `class DutProcessInfo` (`src/gwtest/debug/process.py:34`), and `find_new_zombies()` (`src/gwtest/debug/process.py:68`) / `wait_and_find_new_zombies()` (`src/gwtest/debug/process.py:99`) compute delta leaks against a pre-test baseline.

## 2. Data Structures & Collectors

- `DutCommandCollector` (`src/gwtest/debug/base.py:19`): alias of `gwtest.core.CommandExecutor`.
- `class DebugArtifact` (`src/gwtest/debug/base.py:87`) & `class FailureTriageManager` (`src/gwtest/debug/base.py:94`).
- `class SshDutCollector` (`src/gwtest/debug/ssh_collector.py:147`), `class SerialDutCollector` (`src/gwtest/debug/serial_collector.py:21`), `class ExternalScriptCollector` (`src/gwtest/debug/base.py:22`).
- `class DutProcessInfo` (`src/gwtest/debug/process.py:34`) & `class DutProcessProbe` (`src/gwtest/debug/process.py:84`).

## 3. Key Symbol Coordinates

- `class ExternalScriptCollector` (`src/gwtest/debug/base.py:25`), `class DebugArtifact` (`src/gwtest/debug/base.py:84`), `class FailureTriageManager` (`src/gwtest/debug/base.py:94`), `resolve_collector()` (`src/gwtest/debug/base.py:110`), `collect_failure_bundle()` (`src/gwtest/debug/base.py:123`)
- `class DutProcessInfo` (`src/gwtest/debug/process.py:34`), `parse_zombie_snapshot()` (`src/gwtest/debug/process.py:47`), `find_new_zombies()` (`src/gwtest/debug/process.py:68`), `format_zombies()` (`src/gwtest/debug/process.py:77`), `class DutProcessProbe` (`src/gwtest/debug/process.py:84`), `list_zombies()` (`src/gwtest/debug/process.py:90`), `wait_and_find_new_zombies()` (`src/gwtest/debug/process.py:99`)
- `class SerialDutCollector` (`src/gwtest/debug/serial_collector.py:21`), `_read_until_complete_result()` (`src/gwtest/debug/serial_collector.py:27`), `_ensure_logged_in()` (`src/gwtest/debug/serial_collector.py:73`), `run_command()` (`src/gwtest/debug/serial_collector.py:162`)
- `build_wrapped_payload()` (`src/gwtest/debug/ssh_collector.py:23`), `extract_marked_result()` (`src/gwtest/debug/ssh_collector.py:74`), `extract_marked_output()` (`src/gwtest/debug/ssh_collector.py:108`), `class SshDutCollector` (`src/gwtest/debug/ssh_collector.py:147`), `build_argv()` (`src/gwtest/debug/ssh_collector.py:153`), `build_env()` (`src/gwtest/debug/ssh_collector.py:196`), `run_command()` (`src/gwtest/debug/ssh_collector.py:202`), `main()` (`src/gwtest/debug/ssh_collector.py:397`)
- `build_ping_triage_command()` (`src/gwtest/debug/triage.py:8`), `build_default_triage_command()` (`src/gwtest/debug/triage.py:36`), `triage_command_for_nodeid()` (`src/gwtest/debug/triage.py:46`)

## 4. Runtime Verification & Untested Paths

- **Verified Evidence (git `ec13bd1`):** Unit and subprocess integration tests in `tests/unit/test_core.py`, `tests/unit/test_serial_collector.py`, `tests/unit/test_zombie_probe.py`, and `tests/unit/test_adapters.py` (`85 passed`), including real Linux kernel zombie detection via `ZOMBIE_SCAN_COMMAND`, simulated embedded SSH CLI breakout + real POSIX `sh` pipeline exit-code extraction (`SshDutCollector` -> `CommandConfigAdapter`), fake UART prompt state transitions + non-zero exit code propagation, `ExternalScriptCollector` script execution, and `shlex.quote` injection resistance in `build_ping_triage_command()`.
- **Static / Hardware-Only Paths (`[STATIC]`):** Physical `pyserial` `/dev/ttyUSB*` I/O and live OpenSSH daemon connections over `ip netns exec` are tested via mocked transports/subprocesses offline.
