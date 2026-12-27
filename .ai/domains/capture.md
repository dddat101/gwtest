# Module: capture
**Source paths:** `src/gwtest/capture`
**Last updated:** 2026-12-27
**Overall Status:** `[VERIFIED]`

## 1. Core Execution Flows (Call Graph)

- `[VERIFIED]` **Per-Testcase Capture Decision & Startup:**
  1. `parse_pcap_marker_options()` (`src/gwtest/capture/manager.py:43`) validates `@pytest.mark.pcap(...)` keyword overrides (`bpf`, `interface`, `inject_tls_keys`, `extra_points`) into `class CaptureMarkerOptions` (`src/gwtest/capture/manager.py:30`).
  2. `PcapCaptureManager.should_capture()` (`src/gwtest/capture/manager.py:168`) skips `@pytest.mark.unit` tests and evaluates `CaptureConfig.mode` (`off`, `all`, `marked`, `failed`).
  3. `PcapCaptureManager.start_test_capture()` (`src/gwtest/capture/manager.py:212`) lazily creates `<output_dir>/<YYYYMMDD_HHMMSS[_NN]>/` via `_ensure_run_dir()` (`src/gwtest/capture/manager.py:179`), allocates a collision-safe stem via `sanitize_test_stem()` (`src/gwtest/capture/manifest.py:17`), resolves interface and BPF via `resolve_default_interface()` (`src/gwtest/capture/runner.py:43`) and `derive_default_bpf()` (`src/gwtest/capture/runner.py:19`), starts primary + optional secondary captures (`_merge_extra_points()` (`src/gwtest/capture/manager.py:192`)), and returns `class ActiveCaptureHandle` (`src/gwtest/capture/manager.py:107`) carrying a per-test `ssl_keylog_file`.

- `[VERIFIED]` **Process Termination, TLS Key Injection & Manifest Persistence:**
  1. `PcapCaptureManager.finish_test_capture()` (`src/gwtest/capture/manager.py:334`) stops all `RunningCapture` handles via `_stop_handle_processes()` (`src/gwtest/capture/manager.py:314`) -> `SubprocessTcpdumpRunner.stop_capture()` (`src/gwtest/capture/runner.py:245`) (`SIGINT` -> `SIGTERM` -> `SIGKILL` over process group via `_signal_group()` (`src/gwtest/capture/runner.py:227`)).
  2. Skipped tests (and passing tests when `mode == "failed"`) discard staging artifacts via `_discard_staging()` (`src/gwtest/capture/manager.py:327`) and increment `CaptureRunManifest.record_discarded_skip()` (`src/gwtest/capture/manifest.py:120`).
  3. Retained captures invoke `EditcapPackager.package()` (`src/gwtest/capture/packaging.py:75`) to embed TLS secrets (`editcap --inject-secrets tls,<keylog> <raw.pcap> <out.pcapng>`) with graceful raw `.pcap` fallback (`_preserve_raw()` (`src/gwtest/capture/packaging.py:91`)) when `editcap` is unavailable or fails, optionally counting frames via `_count_packets()` (`src/gwtest/capture/packaging.py:60`), and record `class CaptureEntry` (`src/gwtest/capture/manifest.py:53`) in `CaptureRunManifest.write_json()` (`src/gwtest/capture/manifest.py:137`).
  4. `PcapCaptureManager.finalize_run()` (`src/gwtest/capture/manager.py:406`) cleans any surviving active handles (`cleanup_active()` (`src/gwtest/capture/manager.py:421`)), writes final `manifest.json`, and updates the `<output_dir>/latest` symlink.

## 2. Data Structures & Resource Ownership

- `class CaptureMarkerOptions` (`src/gwtest/capture/manager.py:30`): frozen per-test marker overrides.
- `class ActiveCaptureHandle` (`src/gwtest/capture/manager.py:107`): per-test staging paths, `ssl_keylog_file`, primary `class RunningCapture` (`src/gwtest/capture/runner.py:54`), and `extra_captures`. Kept in `PcapCaptureManager._active_handles` until `_stop_handle_processes()` completes so `KeyboardInterrupt` triggers `_cleanup_weak_manager()` (`src/gwtest/capture/manager.py:118`).
- `class PackagedArtifact` (`src/gwtest/capture/packaging.py:33`), `class ExtraPointArtifact` (`src/gwtest/capture/manifest.py:33`), `class CaptureEntry` (`src/gwtest/capture/manifest.py:53`), and `class CaptureRunManifest` (`src/gwtest/capture/manifest.py:84`).

## 3. Branching Points & Edge Cases

- `SubprocessTcpdumpRunner.build_tcpdump_argv()` (`src/gwtest/capture/runner.py:118`) always passes `-U --immediate-mode` (avoiding Linux `TPACKET_V3` 1s ring drops), prepends `sudo -n` when non-root, prepends `ip netns exec <ns>` when `netns` is set, adds `-Z <user>` under `sudo` so staging files remain readable, and omits the BPF argument when `bpf_filter == ""` (explicit unfiltered capture).
- `SubprocessTcpdumpRunner.start_capture()` (`src/gwtest/capture/runner.py:154`) appends `/usr/sbin:/sbin` to `shutil.which` search path on POSIX so unprivileged user `PATH` values still locate `/usr/sbin/tcpdump`.
- In `mock` mode, secondary `extra_points` requiring `netns` degrade gracefully with warnings rather than aborting offline test runs (`src/gwtest/capture/manager.py:278`).

## 4. Key Symbol Coordinates

- `class CaptureMarkerOptions` (`src/gwtest/capture/manager.py:30`), `parse_pcap_marker_options()` (`src/gwtest/capture/manager.py:43`), `class ActiveCaptureHandle` (`src/gwtest/capture/manager.py:107`), `class PcapCaptureManager` (`src/gwtest/capture/manager.py:124`), `should_capture()` (`src/gwtest/capture/manager.py:168`), `start_test_capture()` (`src/gwtest/capture/manager.py:212`), `finish_test_capture()` (`src/gwtest/capture/manager.py:334`), `finalize_run()` (`src/gwtest/capture/manager.py:406`), `cleanup_active()` (`src/gwtest/capture/manager.py:421`)
- `sanitize_test_stem()` (`src/gwtest/capture/manifest.py:17`), `class ExtraPointArtifact` (`src/gwtest/capture/manifest.py:33`), `class CaptureEntry` (`src/gwtest/capture/manifest.py:53`), `class CaptureRunManifest` (`src/gwtest/capture/manifest.py:84`), `write_json()` (`src/gwtest/capture/manifest.py:137`)
- `class PackagedArtifact` (`src/gwtest/capture/packaging.py:33`), `class EditcapPackager` (`src/gwtest/capture/packaging.py:42`), `package()` (`src/gwtest/capture/packaging.py:75`)
- `derive_default_bpf()` (`src/gwtest/capture/runner.py:19`), `resolve_default_interface()` (`src/gwtest/capture/runner.py:43`), `class CaptureProcessRunner` (`src/gwtest/capture/runner.py:67`), `class SubprocessTcpdumpRunner` (`src/gwtest/capture/runner.py:91`), `build_tcpdump_argv()` (`src/gwtest/capture/runner.py:118`), `start_capture()` (`src/gwtest/capture/runner.py:154`), `stop_capture()` (`src/gwtest/capture/runner.py:245`)

## 5. Runtime Verification & Untested Paths

- **Verified Evidence (git `63255f9`):** 23 unit and subprocess integration tests in `tests/unit/test_capture.py` (`pytest -v` -> all passed), covering BPF derivation, interface defaults, `tcpdump` argv generation, `EditcapPackager` secret injection/fallback/timeout handling, stem collision hashing, `KeyboardInterrupt` handle retention, and dual-client + setup-failure pytest lifecycle.
- **Static / Hardware-Only Paths (`[STATIC]`):** Spawning real privileged `sudo -n tcpdump` and real `editcap`/`tshark` binaries against live network traffic is mocked in offline CI and requires host `tcpdump`/`wireshark-common` + `sudo` privileges on live labs.
