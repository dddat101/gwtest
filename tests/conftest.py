"""Pytest CLI options, session fixtures, and automatic failure-triage hooks for gwtest."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, Optional

import pytest

from gwtest import (
    CommandConfigAdapter,
    ConnectionConfig,
    GatewayClient,
    HttpTraceRecorder,
    PingTargetsConfig,
    RuntimeConfig,
    SystemCliResource,
    load_runtime_config,
)
from gwtest.capture import (
    ActiveCaptureHandle,
    PcapCaptureManager,
    parse_pcap_marker_options,
)
from gwtest.core.logging_utils import SessionLogTee
from gwtest.debug import DutProcessProbe, FailureTriageManager
from gwtest.mock import MockCliExecutor, MockGatewayServer

_GWTEST_LOG_KEY: pytest.StashKey[tuple[SessionLogTee, Any, Any]] = pytest.StashKey()


def pytest_addoption(parser: pytest.Parser) -> None:
    """Register gwtest profile, target, PCAP, adapter, and DUT failure-triage CLI options."""
    group = parser.getgroup("gwtest", "Gateway validation framework options")
    group.addoption(
        "--mode",
        action="store",
        choices=("mock", "live"),
        default=None,
        help="Execution mode override: mock or live (default from profile YAML).",
    )
    group.addoption(
        "--profile",
        action="store",
        default=None,
        help="Profile name or YAML path under config/profiles/ (default: mock).",
    )
    group.addoption(
        "--endpoints-file",
        action="store",
        default=None,
        help="Override path to declarative endpoints.yaml.",
    )
    group.addoption(
        "--dut-url",
        action="store",
        default=None,
        help="Live gateway DUT base URL (e.g. https://192.168.1.1). Promotes mode to live.",
    )
    group.addoption(
        "--netns",
        action="store",
        default=None,
        help="Linux network namespace for DUT HTTP/HTTPS and SSH access (default: ns-pc in live mode).",
    )
    group.addoption(
        "--no-netns",
        action="store_true",
        default=None,
        help="Disable network namespace and connect directly from host network stack.",
    )
    group.addoption(
        "--api-prefix",
        action="store",
        default=None,
        help="Override API version prefix (default from endpoints.yaml, e.g. /api/v1).",
    )
    group.addoption(
        "--token-header",
        action="store",
        default=None,
        help="Override HTTP session token header name (default: Access-Token).",
    )
    group.addoption("--dut-user", action="store", default=None, help="Gateway API username.")
    group.addoption("--dut-pass", action="store", default=None, help="Gateway API password.")
    group.addoption(
        "--dut-verify-tls",
        action="store_true",
        default=None,
        help="Enforce TLS certificate verification.",
    )
    group.addoption("--api-timeout", action="store", type=float, default=None, help="HTTP timeout (s).")
    group.addoption(
        "--api-poll-interval",
        action="store",
        type=float,
        default=None,
        help="Async polling interval (s).",
    )
    group.addoption(
        "--api-poll-timeout",
        action="store",
        type=float,
        default=None,
        help="Async polling deadline (s).",
    )
    group.addoption(
        "--dut-debug",
        action="store_true",
        default=None,
        help="Collect DUT diagnostics (SSH/Serial/External) automatically on test failure.",
    )
    group.addoption(
        "--no-dut-debug",
        action="store_true",
        default=None,
        help="Disable automatic DUT diagnostic collection even if enabled in profile YAML.",
    )
    group.addoption(
        "--trace-http",
        action="store_true",
        default=False,
        help="Print redacted HTTP request and response traces for every test (pass or fail).",
    )
    group.addoption(
        "--dut-transport",
        action="store",
        choices=("ssh", "serial", "external"),
        default=None,
        help="DUT debug/config transport: ssh, serial, or external.",
    )
    group.addoption("--dut-ssh-host", action="store", default=None, help="DUT SSH host.")
    group.addoption("--dut-ssh-port", action="store", type=int, default=None, help="DUT SSH port.")
    group.addoption("--dut-ssh-user", action="store", default=None, help="DUT SSH username.")
    group.addoption("--dut-ssh-pass", action="store", default=None, help="DUT SSH password.")
    group.addoption("--dut-ssh-key", action="store", default=None, help="DUT SSH private key path.")
    group.addoption("--dut-serial-dev", action="store", default=None, help="DUT serial device path.")
    group.addoption("--dut-serial-baud", action="store", type=int, default=None, help="DUT serial baud rate.")
    group.addoption("--dut-serial-user", action="store", default=None, help="DUT serial console username.")
    group.addoption("--dut-serial-pass", action="store", default=None, help="DUT serial console password.")
    group.addoption("--dut-netns", action="store", default=None, help="Linux netns for DUT SSH.")
    group.addoption("--dut-iface", action="store", default=None, help="Outbound interface for DUT SSH/external.")
    group.addoption(
        "--debug-collector",
        action="store",
        default=None,
        help="Optional external diagnostic/config collector script path.",
    )
    group.addoption(
        "--debug-output-dir",
        action="store",
        default=None,
        help="Output directory for failure triage logs (default: artifacts/debug).",
    )
    group.addoption(
        "--trace-buffer-size",
        action="store",
        type=int,
        default=None,
        help="Maximum redacted HTTP exchanges retained per test (default: 20).",
    )
    group.addoption(
        "--debug-timeout",
        action="store",
        type=float,
        default=None,
        help="Timeout (s) for DUT debug/config command execution (default: 15).",
    )
    group.addoption(
        "--ping-result-file",
        action="store",
        default=None,
        help="Optional DUT-side ping output file inspected during ping failure triage.",
    )
    group.addoption("--ping-ipv4-target", action="store", default=None, help="Reachable IPv4 target.")
    group.addoption(
        "--ping-ipv4-unreachable",
        action="store",
        default=None,
        help="Unreachable IPv4 target for packet loss testing.",
    )
    group.addoption("--ping-hostname", action="store", default=None, help="Resolvable DNS hostname.")
    group.addoption(
        "--ping-hostname-unresolvable",
        action="store",
        default=None,
        help="Unresolvable DNS hostname for negative resolution testing.",
    )
    group.addoption("--ping-ipv6-target", action="store", default=None, help="Reachable IPv6 target.")
    group.addoption(
        "--pcap",
        action="store",
        choices=("off", "all", "marked", "failed"),
        default=None,
        help="Per-testcase PCAP capture mode: off (default), all, marked, or failed.",
    )
    group.addoption(
        "--pcap-dir",
        action="store",
        default=None,
        help="Root directory for per-testcase PCAP capture bundles (default: artifacts/captures).",
    )
    group.addoption(
        "--pcap-netns",
        action="store",
        default=None,
        help="Override Linux network namespace for primary client PCAP capture.",
    )
    group.addoption(
        "--pcap-iface",
        action="store",
        default=None,
        help="Override capture interface (default: eth0 with netns, lo in mock, any on host).",
    )
    group.addoption(
        "--pcap-bpf",
        action="store",
        default=None,
        help="Override primary BPF filter (pass empty string '' to capture unfiltered traffic).",
    )
    group.addoption(
        "--no-pcap-tls-keys",
        action="store_true",
        default=None,
        help="Disable per-testcase TLS session keylogging and editcap secret injection.",
    )
    group.addoption(
        "-L",
        "--gwtest-log",
        action="store",
        default=None,
        metavar="PATH",
        help="Tee full pytest session output and HTTP traces (ANSI-stripped) to a log file.",
    )


@pytest.hookimpl(trylast=True)
def pytest_configure(config: pytest.Config) -> None:
    log_opt = config.getoption("--gwtest-log", default=None)
    if not log_opt:
        return
    session = SessionLogTee(
        Path(str(log_opt)),
        header=f"=== gwtest pytest log started at {datetime.now(timezone.utc).isoformat()} ===",
    )
    session.start()
    tr = config.pluginmanager.get_plugin("terminalreporter")
    orig_tw_file = None
    if tr is not None and hasattr(tr, "_tw") and hasattr(tr._tw, "_file"):
        orig_tw_file = tr._tw._file
        if orig_tw_file is not None:
            tr._tw._file = session.wrap_stream(orig_tw_file)
    config.stash[_GWTEST_LOG_KEY] = (session, tr, orig_tw_file)


@pytest.hookimpl(trylast=True)
def pytest_unconfigure(config: pytest.Config) -> None:
    entry = config.stash.get(_GWTEST_LOG_KEY, None)
    if entry is None:
        return
    session, tr, orig_tw_file = entry
    if tr is not None and hasattr(tr, "_tw") and orig_tw_file is not None:
        tr._tw._file = orig_tw_file
    session.stop()


def _extract_cli_overrides(pytestconfig: pytest.Config) -> dict[str, object]:
    keys = (
        "mode",
        "profile",
        "endpoints_file",
        "dut_url",
        "netns",
        "no_netns",
        "api_prefix",
        "token_header",
        "dut_user",
        "dut_pass",
        "dut_verify_tls",
        "api_timeout",
        "api_poll_interval",
        "api_poll_timeout",
        "dut_debug",
        "no_dut_debug",
        "dut_transport",
        "dut_ssh_host",
        "dut_ssh_port",
        "dut_ssh_user",
        "dut_ssh_pass",
        "dut_ssh_key",
        "dut_serial_dev",
        "dut_serial_baud",
        "dut_serial_user",
        "dut_serial_pass",
        "dut_netns",
        "dut_iface",
        "debug_collector",
        "debug_output_dir",
        "trace_buffer_size",
        "debug_timeout",
        "ping_result_file",
        "ping_ipv4_target",
        "ping_ipv4_unreachable",
        "ping_hostname",
        "ping_hostname_unresolvable",
        "ping_ipv6_target",
        "pcap",
        "pcap_dir",
        "pcap_netns",
        "pcap_iface",
        "pcap_bpf",
        "no_pcap_tls_keys",
    )
    overrides: dict[str, object] = {}
    for key in keys:
        flag = "--" + key.replace("_", "-")
        value = pytestconfig.getoption(flag)
        if value is not None:
            overrides[key] = value
    return overrides


@pytest.fixture(scope="session")
def runtime_config(pytestconfig: pytest.Config) -> RuntimeConfig:
    """Resolve immutable session RuntimeConfig from CLI, env, and YAML profile."""
    return load_runtime_config(cli_overrides=_extract_cli_overrides(pytestconfig))


@pytest.fixture(scope="session")
def mock_server(runtime_config: RuntimeConfig) -> Iterator[Optional[MockGatewayServer]]:
    """Run local registry-driven MockGatewayServer when executing in mock mode."""
    if runtime_config.is_live():
        yield None
        return
    with MockGatewayServer(runtime_config) as server:
        yield server


@pytest.fixture(scope="session")
def effective_connection(
    runtime_config: RuntimeConfig,
    mock_server: Optional[MockGatewayServer],
) -> ConnectionConfig:
    """Return ConnectionConfig bound to either the live DUT or ephemeral mock server."""
    if mock_server is not None:
        return runtime_config.connection.with_base_url(mock_server.base_url)
    return runtime_config.connection


@pytest.fixture(scope="session")
def ping_targets(runtime_config: RuntimeConfig) -> PingTargetsConfig:
    """Expose resolved immutable ping targets."""
    return runtime_config.targets


@pytest.fixture(scope="session")
def triage_manager(runtime_config: RuntimeConfig) -> FailureTriageManager:
    """Session-scoped failure triage manager for HTTP traces and optional DUT telemetry."""
    return FailureTriageManager(runtime_config.debug)


@pytest.fixture(scope="session")
def mock_cli_executor(runtime_config: RuntimeConfig) -> Optional[MockCliExecutor]:
    """Expose stateful in-memory MockCliExecutor when running offline in mock mode."""
    if runtime_config.is_live() or runtime_config.debug.external_collector is not None:
        return None
    return MockCliExecutor()


@pytest.fixture(scope="session")
def config_adapter(
    runtime_config: RuntimeConfig,
    triage_manager: FailureTriageManager,
    mock_cli_executor: Optional[MockCliExecutor],
) -> CommandConfigAdapter:
    """Session-scoped CommandConfigAdapter (mock CLI offline; SSH/Serial/External live)."""
    has_external = runtime_config.debug.external_collector is not None
    if mock_cli_executor is not None and not runtime_config.is_live() and not has_external:
        return CommandConfigAdapter("mock-cli", mock_cli_executor)
    adapter_name = (
        "external"
        if runtime_config.debug.transport == "external" or has_external
        else runtime_config.debug.transport
    )
    return CommandConfigAdapter(adapter_name, triage_manager.resolve_collector())


@pytest.fixture()
def system_cli(
    config_adapter: CommandConfigAdapter,
    mock_cli_executor: Optional[MockCliExecutor],
) -> Iterator[SystemCliResource]:
    """Provide a typed SystemCliResource with guaranteed state reset on mock teardown."""
    if mock_cli_executor is not None:
        mock_cli_executor.reset()
    resource = SystemCliResource(config_adapter)
    try:
        yield resource
    finally:
        if mock_cli_executor is not None:
            mock_cli_executor.reset()


@pytest.fixture(scope="session")
def dut_process_probe(
    runtime_config: RuntimeConfig,
    triage_manager: FailureTriageManager,
) -> DutProcessProbe:
    """Session-scoped DUT /proc zombie process probe for live diagnostics verification."""
    if not runtime_config.is_live():
        pytest.skip(
            "DUT zombie process checks require live mode (--profile dut.local / --dut-url) "
            "with DUT SSH/Serial access."
        )
    probe = DutProcessProbe(triage_manager.resolve_collector())
    try:
        probe.list_zombies()
    except RuntimeError as exc:
        pytest.skip(
            "DUT process probe could not connect "
            "(configure debug.host/user/password/key or --dut-ssh-* / --dut-transport serial): "
            f"{exc}"
        )
    return probe


@pytest.fixture()
def http_trace_recorder(
    request: pytest.FixtureRequest,
    runtime_config: RuntimeConfig,
) -> HttpTraceRecorder:
    """Per-test redacted HTTP trace buffer attached automatically to failure bundles."""
    recorder = HttpTraceRecorder(max_entries=runtime_config.debug.trace_buffer_size)
    setattr(request.node, "_gwtest_http_trace_recorder", recorder)
    return recorder


@pytest.fixture(scope="session")
def pcap_capture_manager(
    runtime_config: RuntimeConfig,
    effective_connection: ConnectionConfig,
) -> Iterator[PcapCaptureManager]:
    """Session-scoped per-testcase PCAP capture manager with lazy run directory and manifest."""
    manager = PcapCaptureManager(
        runtime_config.capture,
        runtime_mode=runtime_config.mode,
        base_url=effective_connection.normalized_base_url(),
    )
    try:
        yield manager
    finally:
        manager.finalize_run()


@pytest.fixture()
def test_pcap_capture(
    request: pytest.FixtureRequest,
    pcap_capture_manager: PcapCaptureManager,
) -> Iterator[Optional[ActiveCaptureHandle]]:
    """Outer per-testcase capture wrapper ensuring full TLS handshake and clean teardown flush."""
    pcap_marker = request.node.get_closest_marker("pcap")
    has_marker = pcap_marker is not None
    is_unit = request.node.get_closest_marker("unit") is not None
    marker_opts = (
        parse_pcap_marker_options(pcap_marker.kwargs, args=pcap_marker.args)
        if pcap_marker is not None
        else None
    )

    handle = pcap_capture_manager.start_test_capture(
        request.node.nodeid,
        has_marker=has_marker,
        is_unit_test=is_unit,
        marker_options=marker_opts,
    )
    try:
        yield handle
    finally:
        if handle is not None:
            outcome = str(getattr(request.node, "_gwtest_capture_outcome", "passed"))
            duration_s = float(getattr(request.node, "_gwtest_capture_duration", 0.0))
            entry = pcap_capture_manager.finish_test_capture(
                handle,
                outcome=outcome,
                duration_s=duration_s,
            )
            if entry is not None and pcap_capture_manager.run_dir is not None:
                setattr(request.node, "_gwtest_capture_entry", entry)
                verbose = getattr(request.config.option, "verbose", 0) or 0
                trace_http = bool(request.config.getoption("--trace-http"))
                if verbose > 0 or trace_http:
                    tr = request.config.pluginmanager.get_plugin("terminalreporter")
                    if tr is not None:
                        pcap_path = pcap_capture_manager.run_dir / entry.pcap_file
                        tr.write_line(
                            f"[gwtest pcap] {pcap_path} "
                            f"(tls_decrypted={entry.tls_decrypted}, packets={entry.packet_count})"
                        )


@pytest.fixture()
def api_client(
    runtime_config: RuntimeConfig,
    effective_connection: ConnectionConfig,
    http_trace_recorder: HttpTraceRecorder,
    triage_manager: FailureTriageManager,
    test_pcap_capture: Optional[ActiveCaptureHandle],
) -> Iterator[GatewayClient]:
    """Provide an unauthenticated GatewayClient instance."""
    del triage_manager
    keylog_file = test_pcap_capture.ssl_keylog_file if test_pcap_capture is not None else None
    with GatewayClient.from_runtime_config(
        runtime_config,
        connection_override=effective_connection,
        trace_recorder=http_trace_recorder,
        ssl_keylog_file=keylog_file,
    ) as client:
        yield client


@pytest.fixture()
def authed_client(
    runtime_config: RuntimeConfig,
    effective_connection: ConnectionConfig,
    http_trace_recorder: HttpTraceRecorder,
    triage_manager: FailureTriageManager,
    test_pcap_capture: Optional[ActiveCaptureHandle],
) -> Iterator[GatewayClient]:
    """Provide an authenticated GatewayClient with guaranteed logout teardown."""
    del triage_manager
    keylog_file = test_pcap_capture.ssl_keylog_file if test_pcap_capture is not None else None
    with GatewayClient.from_runtime_config(
        runtime_config,
        connection_override=effective_connection,
        trace_recorder=http_trace_recorder,
        ssl_keylog_file=keylog_file,
    ) as client:
        client.gateway.login()
        try:
            yield client
        finally:
            if client.access_token:
                try:
                    client.gateway.logout()
                except Exception:
                    pass


@pytest.fixture()
def clean_ping_session(authed_client: GatewayClient) -> Iterator[GatewayClient]:
    """Ensure no active or stale ping session remains before and after each test."""
    authed_client.service.diagnostics_ping_stop()
    try:
        yield authed_client
    finally:
        if authed_client.access_token:
            try:
                authed_client.service.diagnostics_ping_stop()
            except Exception:
                pass


def _resolve_optional_fixture(item: pytest.Item, name: str) -> Any:
    funcargs = getattr(item, "funcargs", None)
    if isinstance(funcargs, dict) and name in funcargs:
        return funcargs[name]
    req = getattr(item, "_request", None)
    if req is not None:
        try:
            return req.getfixturevalue(name)
        except Exception:
            return None
    return None


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(
    item: pytest.Item,
    call: pytest.CallInfo[object],
) -> Iterator[None]:
    """Record capture outcomes, persist failure triage bundles, and display optional HTTP traces."""
    del call
    outcome = yield
    report = outcome.get_result()

    if report.when == "setup":
        if report.failed:
            setattr(item, "_gwtest_capture_outcome", "failed")
            setattr(item, "_gwtest_capture_duration", float(getattr(report, "duration", 0.0)))
        elif report.skipped:
            setattr(item, "_gwtest_capture_outcome", "skipped")
            setattr(item, "_gwtest_capture_duration", float(getattr(report, "duration", 0.0)))
            return
        else:
            return
    elif report.when == "call":
        setattr(item, "_gwtest_capture_outcome", str(report.outcome))
        setattr(item, "_gwtest_capture_duration", float(getattr(report, "duration", 0.0)))
    else:
        return

    funcargs = getattr(item, "funcargs", None)
    recorder = getattr(item, "_gwtest_http_trace_recorder", None)
    if recorder is None and isinstance(funcargs, dict):
        recorder = funcargs.get("http_trace_recorder")
    has_http_entries = isinstance(recorder, HttpTraceRecorder) and bool(recorder.entries())

    if report.when == "call" and not report.failed:
        if has_http_entries and bool(item.config.getoption("--trace-http")):
            assert isinstance(recorder, HttpTraceRecorder)
            trace_text = recorder.format_text()
            report.sections.append(("gwtest HTTP trace", trace_text))
            tr = item.config.pluginmanager.get_plugin("terminalreporter")
            if tr is not None:
                tr.write_line("")
                tr.write_sep("-", f"HTTP Trace: {item.nodeid}")
                tr.write_line(trace_text)
        return

    if not report.failed or getattr(item, "_gwtest_triage_done", False):
        return

    is_unit = item.get_closest_marker("unit") is not None
    rt_cfg = (
        funcargs.get("runtime_config")
        if isinstance(funcargs, dict) and "runtime_config" in funcargs
        else (None if is_unit and not has_http_entries else _resolve_optional_fixture(item, "runtime_config"))
    )
    collect_dut = bool(
        not is_unit
        and isinstance(rt_cfg, RuntimeConfig)
        and rt_cfg.debug.enabled
        and (rt_cfg.is_live() or rt_cfg.debug.external_collector is not None)
    )
    if not has_http_entries and not collect_dut:
        return

    manager = _resolve_optional_fixture(item, "triage_manager")
    if not isinstance(manager, FailureTriageManager):
        return

    setattr(item, "_gwtest_triage_done", True)
    artifact = manager.collect_failure_bundle(
        item.nodeid,
        trace_recorder=recorder if has_http_entries else None,
        failure_text=str(report.longreprtext)[:2500],
        collect_dut=collect_dut,
    )
    report.sections.append(("gwtest triage artifact", artifact.summary))
    if has_http_entries and isinstance(recorder, HttpTraceRecorder):
        report.sections.append(("gwtest HTTP trace", recorder.format_text()))
