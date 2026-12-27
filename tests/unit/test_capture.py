"""Unit and integration tests for opt-in per-testcase PCAP capture."""

from __future__ import annotations

from pathlib import Path
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
import ssl
import subprocess
import sys
import threading

import pytest

from gwtest import (
    CaptureConfig,
    CaptureError,
    CapturePointConfig,
    ConfigError,
    ConnectionConfig,
    load_runtime_config,
)


@pytest.mark.unit
def test_capture_config_defaults_and_precedence(tmp_path: Path) -> None:
    profile = tmp_path / "live.yaml"
    profile.write_text(
        """
mode: live
connection:
  base_url: "https://192.168.1.1"
  netns: "ns-pc"
pcap:
  mode: "marked"
  output_dir: "custom_caps"
  interface: "eth0"
  bpf_filter: "tcp port 443"
  inject_tls_keys: true
  extra_points:
    - name: "wan"
      netns: "ns-wan"
      interface: "eth0"
""",
        encoding="utf-8",
    )

    cfg = load_runtime_config(profile=str(profile), project_root=tmp_path, environ={})
    assert isinstance(cfg.capture, CaptureConfig)
    assert cfg.capture.mode == "marked"
    assert cfg.capture.output_dir == tmp_path / "custom_caps"
    assert cfg.capture.netns == "ns-pc"
    assert cfg.capture.interface == "eth0"
    assert cfg.capture.bpf_filter == "tcp port 443"
    assert cfg.capture.snaplen == 0
    assert cfg.capture.inject_tls_keys is True
    assert cfg.capture.extra_points == (
        CapturePointConfig(name="wan", netns="ns-wan", interface="eth0", bpf_filter=None),
    )

    env_cfg = load_runtime_config(
        profile=str(profile),
        project_root=tmp_path,
        environ={
            "GWTEST_PCAP_MODE": "failed",
            "GWTEST_PCAP_INJECT_TLS_KEYS": "false",
            "GWTEST_PCAP_BPF": "port 8443",
        },
    )
    assert env_cfg.capture.mode == "failed"
    assert env_cfg.capture.inject_tls_keys is False
    assert env_cfg.capture.bpf_filter == "port 8443"

    cli_cfg = load_runtime_config(
        profile=str(profile),
        project_root=tmp_path,
        environ={"GWTEST_PCAP_MODE": "failed", "GWTEST_PCAP_BPF": "port 8443"},
        cli_overrides={
            "pcap": "all",
            "pcap_bpf": "",
            "no_pcap_tls_keys": True,
        },
    )
    assert cli_cfg.capture.mode == "all"
    assert cli_cfg.capture.bpf_filter == ""
    assert cli_cfg.capture.inject_tls_keys is False


@pytest.mark.unit
def test_capture_config_rejects_invalid_mode_and_empty_extra_point_name(tmp_path: Path) -> None:
    profile = tmp_path / "bad.yaml"
    profile.write_text("mode: mock\npcap:\n  mode: invalid\n", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_runtime_config(profile=str(profile), project_root=tmp_path, environ={})

    bad_point = tmp_path / "bad_point.yaml"
    bad_point.write_text(
        "mode: mock\npcap:\n  extra_points:\n    - interface: eth0\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigError):
        load_runtime_config(profile=str(bad_point), project_root=tmp_path, environ={})

    assert issubclass(CaptureError, Exception)


@pytest.mark.unit
def test_netns_http_proxy_passes_ssl_keylog_file_on_argv(tmp_path: Path) -> None:
    from gwtest.core.transport import NetnsHttpProxy

    keylog = tmp_path / "test.keylog"
    proxy = NetnsHttpProxy("ns-pc", ssl_keylog_file=keylog)
    argv = proxy.build_worker_argv()
    assert "--ssl-keylog-file" in argv
    idx = argv.index("--ssl-keylog-file")
    assert argv[idx + 1] == str(keylog)


@pytest.mark.unit
def test_keylog_session_writes_tls_secrets_with_verify_false_without_mutating_env(tmp_path: Path) -> None:
    from gwtest.core.transport import HttpTransport, NetnsHttpProxy, build_keylog_session

    cert = tmp_path / "cert.pem"
    key = tmp_path / "key.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=127.0.0.1",
        ],
        check=True,
        capture_output=True,
    )

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            body = b'{"ok": true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt: str, *args: object) -> None:
            pass

    server = HTTPServer(("127.0.0.1", 0), _Handler)
    srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_ctx.load_cert_chain(certfile=str(cert), keyfile=str(key))
    server.socket = srv_ctx.wrap_socket(server.socket, server_side=True)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    direct_keylog = tmp_path / "direct.keylog"
    worker_keylog = tmp_path / "worker.keylog"
    before_env = os.environ.get("SSLKEYLOGFILE")
    try:
        # 1. Direct HttpTransport with verify_tls=False
        conn = ConnectionConfig(base_url=f"https://127.0.0.1:{port}", verify_tls=False, netns=None)
        transport = HttpTransport(conn, ssl_keylog_file=direct_keylog)
        try:
            assert transport.ssl_keylog_file == direct_keylog
            resp = transport.request("GET", "/ping")
            assert resp.status_code == 200
            assert resp.body == {"ok": True}
        finally:
            transport.close()

        # 2. netns_worker.py invoked with --ssl-keylog-file (without netns privilege)
        worker_script = str(Path(__file__).resolve().parents[2] / "src" / "gwtest" / "core" / "netns_worker.py")
        proxy = NetnsHttpProxy(
            "ns-pc",
            ssl_keylog_file=worker_keylog,
            command_override=[sys.executable, worker_script, "--ssl-keylog-file", str(worker_keylog)],
        )
        worker_transport = HttpTransport(
            ConnectionConfig(base_url=f"https://127.0.0.1:{port}", verify_tls=False, netns="ns-pc"),
            netns_proxy=proxy,
            ssl_keylog_file=worker_keylog,
        )
        try:
            resp2 = worker_transport.request("GET", "/ping")
            assert resp2.status_code == 200
            assert resp2.body == {"ok": True}
        finally:
            worker_transport.close()

        # Confirm build_keylog_session is directly callable
        sess = build_keylog_session(direct_keylog)
        sess.close()
    finally:
        server.shutdown()
        server.server_close()

    assert os.environ.get("SSLKEYLOGFILE") == before_env
    for kl_file in (direct_keylog, worker_keylog):
        content = kl_file.read_text(encoding="utf-8")
        assert any(
            tok in content
            for tok in ("CLIENT_RANDOM", "CLIENT_HANDSHAKE_TRAFFIC_SECRET", "CLIENT_TRAFFIC_SECRET_0")
        ), f"Expected TLS keylog entries in {kl_file}, got: {content!r}"


@pytest.mark.unit
def test_derive_default_bpf_handles_ipv4_ipv6_and_hostnames() -> None:
    from gwtest.capture.runner import derive_default_bpf

    assert derive_default_bpf("https://192.168.1.1") == "host 192.168.1.1 and tcp port 443"
    assert derive_default_bpf("http://127.0.0.1:41234") == "host 127.0.0.1 and tcp port 41234"
    assert derive_default_bpf("https://[2001:db8:10::1]:8443") == "host 2001:db8:10::1 and tcp port 8443"
    assert derive_default_bpf("https://gw.example.test") == "tcp port 443"
    assert derive_default_bpf("") is None


@pytest.mark.unit
def test_resolve_default_interface_selects_eth0_lo_or_any() -> None:
    from gwtest.capture.runner import resolve_default_interface

    assert resolve_default_interface("ns-pc", "https://192.168.1.1") == "eth0"
    assert resolve_default_interface(None, "http://127.0.0.1:8080") == "lo"
    assert resolve_default_interface(None, "https://[::1]:8443") == "lo"
    assert resolve_default_interface(None, "https://192.168.1.1") == "any"


@pytest.mark.unit
def test_tcpdump_argv_includes_sudo_netns_snaplen_user_and_omits_empty_bpf(tmp_path: Path) -> None:
    from gwtest.capture.runner import SubprocessTcpdumpRunner

    runner = SubprocessTcpdumpRunner(euid_override=1000, username_override="tester")
    out = tmp_path / "raw.pcap"

    argv_filtered = runner.build_tcpdump_argv(
        netns="ns-pc",
        interface="eth0",
        raw_pcap_path=out,
        bpf_filter="host 192.168.1.1 and tcp port 443",
        snaplen=0,
    )
    assert argv_filtered == [
        "sudo",
        "-n",
        "ip",
        "netns",
        "exec",
        "ns-pc",
        "tcpdump",
        "-ni",
        "eth0",
        "-s",
        "0",
        "-U",
        "--immediate-mode",
        "-Z",
        "tester",
        "-w",
        str(out),
        "host 192.168.1.1 and tcp port 443",
    ]

    argv_unfiltered = runner.build_tcpdump_argv(
        netns="ns-pc",
        interface="eth0",
        raw_pcap_path=out,
        bpf_filter="",
        snaplen=0,
    )
    assert argv_unfiltered[-2:] == ["-w", str(out)]


@pytest.mark.unit
def test_editcap_packager_injects_tls_keys_and_cleans_staging(tmp_path: Path) -> None:
    from gwtest.capture.packaging import EditcapPackager

    raw_pcap = tmp_path / "001_test.raw.pcap"
    keylog = tmp_path / "001_test.keylog"
    raw_pcap.write_bytes(b"fake-pcap-bytes")
    keylog.write_text("CLIENT_RANDOM deadbeef cafebabe\n", encoding="utf-8")

    commands: list[list[str]] = []

    def fake_run(argv: list[str], stdin_bytes: bytes | None = None) -> tuple[int, str, str]:
        commands.append(argv)
        if argv[0].endswith("editcap"):
            Path(argv[-1]).write_bytes(b"fake-pcapng-bytes")
            return (0, "", "")
        if argv[0].endswith("tshark"):
            assert argv[:3] == [argv[0], "-r", "-"]
            assert stdin_bytes == b"fake-pcapng-bytes"
            return (0, "1\n2\n3\n", "")
        return (1, "", "unexpected")

    packager = EditcapPackager(
        editcap_bin="/usr/bin/editcap",
        tshark_bin="/usr/bin/tshark",
        cmd_runner=fake_run,
    )
    result = packager.package(
        raw_pcap,
        tmp_path / "001_test",
        keylog_path=keylog,
        inject_tls_keys=True,
        keep_raw_artifacts=False,
    )
    assert result.pcap_path == tmp_path / "001_test.pcapng"
    assert result.tls_decrypted is True
    assert result.packet_count == 3
    assert result.warnings == ()
    assert not raw_pcap.exists()
    assert not keylog.exists()
    assert any("--inject-secrets" in cmd for cmd in commands)


@pytest.mark.unit
def test_editcap_packager_falls_back_to_pcap_when_editcap_missing(tmp_path: Path) -> None:
    from gwtest.capture.packaging import EditcapPackager

    raw_pcap = tmp_path / "001_test.raw.pcap"
    keylog = tmp_path / "001_test.keylog"
    raw_pcap.write_bytes(b"fake-pcap")
    keylog.write_text("CLIENT_RANDOM aa bb\n", encoding="utf-8")

    packager = EditcapPackager(editcap_bin=None, tshark_bin=None)
    result = packager.package(raw_pcap, tmp_path / "001_test", keylog_path=keylog, inject_tls_keys=True)
    assert result.pcap_path == tmp_path / "001_test.pcap"
    assert result.pcap_path.exists()
    assert result.tls_decrypted is False
    assert keylog.exists()
    assert len(result.warnings) == 1


class _FakeRunner:
    def __init__(self, fail_points: set[str] | None = None) -> None:
        self.started: list[dict[str, object]] = []
        self.stopped: list[str] = []
        self._fail_points = fail_points or set()

    def start_capture(
        self,
        point_name: str,
        *,
        netns: str | None,
        interface: str,
        raw_pcap_path: Path,
        bpf_filter: str | None,
        snaplen: int,
        startup_wait_s: float,
    ):
        from gwtest.capture.runner import RunningCapture

        if point_name in self._fail_points:
            raise CaptureError(f"boom on {point_name}")
        raw_pcap_path.parent.mkdir(parents=True, exist_ok=True)
        raw_pcap_path.write_bytes(b"fake-pcap")
        self.started.append(
            {"point": point_name, "netns": netns, "interface": interface, "bpf": bpf_filter}
        )
        return RunningCapture(
            point_name=point_name,
            netns=netns,
            interface=interface,
            bpf_filter=bpf_filter,
            raw_pcap_path=raw_pcap_path,
            pid=9999,
            uses_sudo=False,
            process=None,
        )

    def stop_capture(self, handle, *, drain_wait_s: float, stop_timeout_s: float) -> None:
        self.stopped.append(handle.point_name)


@pytest.mark.unit
def test_sanitize_test_stem_prevents_collisions_for_long_parametrized_nodeids() -> None:
    from gwtest.capture import sanitize_test_stem

    prefix = "tests/api/service/test_diagnostics_ping.py::test_ping_schema_validation_rejects_invalid_payload["
    node_a = f"{prefix}{'very_long_case_name_' * 6}case_1]"
    node_b = f"{prefix}{'very_long_case_name_' * 6}case_2]"
    stem_a = sanitize_test_stem(node_a)
    stem_b = sanitize_test_stem(node_b)
    assert len(stem_a) <= 100
    assert len(stem_b) <= 100
    assert stem_a != stem_b


@pytest.mark.unit
def test_manager_off_creates_nothing_and_failed_mode_discards_passes_and_skips(tmp_path: Path) -> None:
    from gwtest.capture import EditcapPackager, PcapCaptureManager

    runner = _FakeRunner()
    off_mgr = PcapCaptureManager(
        CaptureConfig(mode="off", output_dir=tmp_path / "off"),
        runtime_mode="live",
        base_url="https://192.168.1.1",
        runner=runner,
    )
    assert off_mgr.start_test_capture("tests/api/a.py::test_one", has_marker=True, is_unit_test=False) is None
    assert off_mgr.finalize_run() is None
    assert not (tmp_path / "off").exists()

    failed_mgr = PcapCaptureManager(
        CaptureConfig(mode="failed", output_dir=tmp_path / "failed", netns="ns-pc"),
        runtime_mode="live",
        base_url="https://192.168.1.1",
        runner=runner,
        packager=EditcapPackager(editcap_bin=None, tshark_bin=None),
    )
    h_pass = failed_mgr.start_test_capture("tests/api/a.py::test_pass", has_marker=False, is_unit_test=False)
    assert h_pass is not None
    assert failed_mgr.finish_test_capture(h_pass, outcome="passed", duration_s=0.5) is None

    h_skip = failed_mgr.start_test_capture("tests/api/a.py::test_skip", has_marker=False, is_unit_test=False)
    assert h_skip is not None
    assert failed_mgr.finish_test_capture(h_skip, outcome="skipped", duration_s=0.2) is None

    h_fail = failed_mgr.start_test_capture("tests/api/a.py::test_fail", has_marker=False, is_unit_test=False)
    assert h_fail is not None
    entry = failed_mgr.finish_test_capture(h_fail, outcome="failed", duration_s=1.1)
    assert entry is not None
    assert entry.seq == 1
    assert entry.outcome == "failed"

    manifest_path = failed_mgr.finalize_run()
    assert manifest_path is not None and manifest_path.is_file()
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert data["schema_version"] == 1
    assert data["discarded_skipped_count"] == 1
    assert len(data["entries"]) == 1
    assert data["entries"][0]["seq"] == 1
    assert (tmp_path / "failed" / "latest").is_symlink()


@pytest.mark.unit
def test_manager_all_mode_discards_skipped_and_handles_extra_points_merge_and_mock_degrade(tmp_path: Path) -> None:
    from gwtest.capture import CaptureMarkerOptions, EditcapPackager, PcapCaptureManager, parse_pcap_marker_options

    runner = _FakeRunner(fail_points={"aux"})
    cfg = CaptureConfig(
        mode="all",
        output_dir=tmp_path / "live_caps",
        netns="ns-pc",
        extra_points=(
            CapturePointConfig(name="wan", netns="ns-wan", interface="eth0", bpf_filter=None),
            CapturePointConfig(name="aux", netns="ns-stb", interface="eth0", bpf_filter="udp"),
        ),
    )
    mgr = PcapCaptureManager(
        cfg,
        runtime_mode="live",
        base_url="https://192.168.1.1",
        runner=runner,
        packager=EditcapPackager(editcap_bin=None, tshark_bin=None),
    )
    h = mgr.start_test_capture(
        "tests/api/a.py::test_dns",
        has_marker=True,
        is_unit_test=False,
        marker_options=CaptureMarkerOptions(
            extra_points=(CapturePointConfig(name="wan", netns="ns-wan", interface="eth0", bpf_filter="port 53"),)
        ),
    )
    assert h is not None
    entry = mgr.finish_test_capture(h, outcome="passed", duration_s=1.0)
    assert entry is not None
    assert "wan" in entry.extra_pcaps
    assert entry.extra_pcaps["wan"].bpf_filter == "port 53"
    assert "aux" not in entry.extra_pcaps
    assert any("aux" in w for w in entry.warnings)

    # Skipped test in all mode is also discarded and counted
    h_skip = mgr.start_test_capture("tests/api/a.py::test_skip_all", has_marker=False, is_unit_test=False)
    assert h_skip is not None
    assert mgr.finish_test_capture(h_skip, outcome="skipped", duration_s=0.1) is None
    assert mgr.manifest.discarded_skipped_count == 1

    # Mock mode skips netns extra_points cleanly without error
    mock_runner = _FakeRunner()
    mock_mgr = PcapCaptureManager(
        CaptureConfig(
            mode="all",
            output_dir=tmp_path / "mock_caps",
            extra_points=(CapturePointConfig(name="wan", netns="ns-wan", interface="eth0"),),
        ),
        runtime_mode="mock",
        base_url="http://127.0.0.1:8000",
        runner=mock_runner,
        packager=EditcapPackager(editcap_bin=None, tshark_bin=None),
    )
    mh = mock_mgr.start_test_capture("tests/api/a.py::test_mock", has_marker=False, is_unit_test=False)
    assert mh is not None
    me = mock_mgr.finish_test_capture(mh, outcome="passed", duration_s=0.1)
    assert me is not None
    assert me.extra_pcaps == {}
    assert any("wan" in w for w in me.warnings)

    # Marker parser handles empty bpf and empty extra_points list
    parsed = parse_pcap_marker_options(
        {
            "bpf": "",
            "interface": "eth0",
            "inject_tls_keys": False,
            "extra_points": [{"name": "wan", "netns": "ns-wan", "interface": "eth0"}],
        }
    )
    assert parsed.bpf == ""
    assert parsed.inject_tls_keys is False
    assert parsed.extra_points == (CapturePointConfig(name="wan", netns="ns-wan", interface="eth0"),)
    assert parse_pcap_marker_options({"extra_points": []}).extra_points == ()


@pytest.mark.unit
def test_pytest_cli_accepts_pcap_options_without_colliding_with_pytest_capture() -> None:
    repo_root = Path(__file__).resolve().parents[2]
    clean_env = {k: v for k, v in os.environ.items() if not k.startswith("GWTEST_")}
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "tests/api/gateway/test_auth.py",
            "--pcap=off",
            "--capture=no",
            "-q",
        ],
        cwd=str(repo_root),
        env=clean_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr


@pytest.mark.unit
def test_pytest_dual_client_shares_one_capture_and_setup_failure_retains_under_failed_mode(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parents[2]
    conftest_shim = tmp_path / "conftest.py"
    conftest_shim.write_text(
        f"""
import importlib.util
import pytest
from gwtest.capture.packaging import EditcapPackager
from gwtest.capture.runner import RunningCapture

_spec = importlib.util.spec_from_file_location("_gwtest_root_conftest", {str(repo_root / "tests" / "conftest.py")!r})
_mod = importlib.util.module_from_spec(_spec)
assert _spec.loader is not None
_spec.loader.exec_module(_mod)
for _name in dir(_mod):
    if not _name.startswith("__"):
        globals()[_name] = getattr(_mod, _name)


class _InMemRunner:
    def __init__(self) -> None:
        self.start_count = 0

    def start_capture(self, point_name, *, netns, interface, raw_pcap_path, bpf_filter, snaplen, startup_wait_s):
        self.start_count += 1
        raw_pcap_path.parent.mkdir(parents=True, exist_ok=True)
        raw_pcap_path.write_bytes(b"fake-pcap")
        return RunningCapture(point_name, netns, interface, bpf_filter, raw_pcap_path, 1234, False, None)

    def stop_capture(self, handle, *, drain_wait_s, stop_timeout_s):
        pass


@pytest.fixture(scope="session", autouse=True)
def _patch_manager(pcap_capture_manager):
    pcap_capture_manager._runner = _InMemRunner()
    pcap_capture_manager._packager = EditcapPackager(editcap_bin=None, tshark_bin=None)
""",
        encoding="utf-8",
    )
    probe_test = tmp_path / "test_pcap_lifecycle_probe.py"
    probe_test.write_text(
        """
import pytest


@pytest.mark.api
def test_dual_clients_share_single_capture(api_client, authed_client, pcap_capture_manager):
    assert pcap_capture_manager._runner.start_count == 1
    assert api_client._transport.ssl_keylog_file == authed_client._transport.ssl_keylog_file
    assert api_client._transport.ssl_keylog_file is not None


@pytest.fixture()
def failing_authed_client(monkeypatch, request):
    from gwtest.core.auth import ChallengeResponseAuth
    from gwtest.core.exceptions import ApiAuthError

    def _boom(self):
        raise ApiAuthError("simulated login failure during setup")

    monkeypatch.setattr(ChallengeResponseAuth, "login", _boom)
    return request.getfixturevalue("authed_client")


@pytest.mark.api
def test_setup_login_failure_retained(failing_authed_client):
    assert failing_authed_client.access_token
""",
        encoding="utf-8",
    )

    clean_env = {k: v for k, v in os.environ.items() if not k.startswith("GWTEST_")}
    cap_all_dir = tmp_path / "caps_all"
    proc_all = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            f"{probe_test}::test_dual_clients_share_single_capture",
            "-c",
            str(repo_root / "pyproject.toml"),
            "--pcap=all",
            f"--pcap-dir={cap_all_dir}",
            "-q",
        ],
        cwd=str(repo_root),
        env=clean_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_all.returncode == 0, proc_all.stdout + proc_all.stderr

    cap_fail_dir = tmp_path / "caps_fail"
    proc_fail = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            f"{probe_test}::test_setup_login_failure_retained",
            "-c",
            str(repo_root / "pyproject.toml"),
            "--pcap=failed",
            f"--pcap-dir={cap_fail_dir}",
            "-q",
        ],
        cwd=str(repo_root),
        env=clean_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_fail.returncode != 0
    manifest_file = cap_fail_dir / "latest" / "manifest.json"
    assert manifest_file.is_file(), proc_fail.stdout + proc_fail.stderr
    manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
    assert len(manifest["entries"]) == 1
    assert "test_setup_login_failure_retained" in manifest["entries"][0]["nodeid"]
    assert manifest["entries"][0]["outcome"] == "failed"


@pytest.mark.unit
def test_dotted_parametrized_stem_and_extra_point_do_not_truncate_or_overwrite(tmp_path: Path) -> None:
    from gwtest.capture import EditcapPackager, PcapCaptureManager

    def fake_editcap(argv: list[str], stdin_bytes: bytes | None = None) -> tuple[int, str, str]:
        if argv[0].endswith("editcap"):
            Path(argv[-1]).write_bytes(b"pcapng:" + Path(argv[-2]).name.encode("utf-8"))
            return (0, "", "")
        return (1, "", "unexpected")

    runner = _FakeRunner()
    cfg = CaptureConfig(
        mode="all",
        output_dir=tmp_path / "caps",
        netns="ns-pc",
        extra_points=(CapturePointConfig(name="wan", netns="ns-wan", interface="eth0"),),
    )
    mgr = PcapCaptureManager(
        cfg,
        runtime_mode="live",
        base_url="https://192.168.1.1",
        runner=runner,
        packager=EditcapPackager(editcap_bin="/usr/bin/editcap", tshark_bin=None, cmd_runner=fake_editcap),
    )
    nodeid = "tests/api/service/test_diagnostics_ping.py::test_ping[10.10.0.1]"
    handle = mgr.start_test_capture(nodeid, has_marker=False, is_unit_test=False)
    assert handle is not None
    assert handle.ssl_keylog_file is not None
    handle.ssl_keylog_file.write_text("CLIENT_RANDOM aa bb\n", encoding="utf-8")

    entry = mgr.finish_test_capture(handle, outcome="passed", duration_s=0.4)
    assert entry is not None
    assert entry.pcap_file == "001_test_ping_10.10.0.1.pcapng"
    assert entry.extra_pcaps["wan"].pcap_file == "001_test_ping_10.10.0.1__wan.pcapng"
    assert entry.pcap_file != entry.extra_pcaps["wan"].pcap_file
    assert mgr.run_dir is not None
    assert (mgr.run_dir / entry.pcap_file).is_file()
    assert (mgr.run_dir / entry.extra_pcaps["wan"].pcap_file).is_file()


@pytest.mark.unit
def test_handle_stays_in_active_on_keyboard_interrupt_during_stop_and_extra_startup(tmp_path: Path) -> None:
    from gwtest.capture import EditcapPackager, PcapCaptureManager
    from gwtest.capture.runner import RunningCapture

    class _InterruptOnStopRunner(_FakeRunner):
        def __init__(self) -> None:
            super().__init__()
            self.interrupted_once = False

        def stop_capture(self, handle, *, drain_wait_s: float, stop_timeout_s: float) -> None:
            if not self.interrupted_once:
                self.interrupted_once = True
                raise KeyboardInterrupt("simulated ctrl-c during drain")
            super().stop_capture(handle, drain_wait_s=drain_wait_s, stop_timeout_s=stop_timeout_s)

    runner = _InterruptOnStopRunner()
    mgr = PcapCaptureManager(
        CaptureConfig(mode="all", output_dir=tmp_path / "int_caps", netns="ns-pc"),
        runtime_mode="live",
        base_url="https://192.168.1.1",
        runner=runner,
        packager=EditcapPackager(editcap_bin=None, tshark_bin=None),
    )
    handle = mgr.start_test_capture("tests/api/a.py::test_ctrlc", has_marker=False, is_unit_test=False)
    assert handle is not None
    with pytest.raises(KeyboardInterrupt):
        mgr.finish_test_capture(handle, outcome="passed", duration_s=0.2)
    # Handle must still be tracked so cleanup_active() terminates it
    assert id(handle) in mgr._active
    mgr.cleanup_active()
    assert "client" in runner.stopped

    # KeyboardInterrupt during extra_points startup must stop already-started primary capture
    class _InterruptOnExtraStartRunner(_FakeRunner):
        def start_capture(self, point_name, **kwargs):
            if point_name == "wan":
                raise KeyboardInterrupt("ctrl-c during extra start")
            return super().start_capture(point_name, **kwargs)

    runner2 = _InterruptOnExtraStartRunner()
    mgr2 = PcapCaptureManager(
        CaptureConfig(
            mode="all",
            output_dir=tmp_path / "int_extra",
            netns="ns-pc",
            extra_points=(CapturePointConfig(name="wan", netns="ns-wan", interface="eth0"),),
        ),
        runtime_mode="live",
        base_url="https://192.168.1.1",
        runner=runner2,
        packager=EditcapPackager(editcap_bin=None, tshark_bin=None),
    )
    with pytest.raises(KeyboardInterrupt):
        mgr2.start_test_capture("tests/api/a.py::test_extra_ctrlc", has_marker=False, is_unit_test=False)
    assert "client" in runner2.stopped


@pytest.mark.unit
def test_editcap_packager_handles_subprocess_timeout_and_oserror_gracefully(tmp_path: Path) -> None:
    from gwtest.capture.packaging import EditcapPackager

    raw_pcap = tmp_path / "001_timeout.raw.pcap"
    keylog = tmp_path / "001_timeout.keylog"
    raw_pcap.write_bytes(b"fake-pcap")
    keylog.write_text("CLIENT_RANDOM aa bb\n", encoding="utf-8")

    def raising_runner(argv: list[str], stdin_bytes: bytes | None = None) -> tuple[int, str, str]:
        raise subprocess.TimeoutExpired(cmd=argv, timeout=15.0)

    packager = EditcapPackager(editcap_bin="/usr/bin/editcap", tshark_bin=None, cmd_runner=raising_runner)
    result = packager.package(raw_pcap, tmp_path / "001_timeout", keylog_path=keylog, inject_tls_keys=True)
    assert result.pcap_path == tmp_path / "001_timeout.pcap"
    assert result.pcap_path.is_file()
    assert result.tls_decrypted is False
    assert any("timed out" in w.lower() or "timeout" in w.lower() for w in result.warnings)

    raw_plain = tmp_path / "002_oserr.raw.pcap"
    raw_plain.write_bytes(b"fake-pcap-plain")

    def oserr_runner(argv: list[str], stdin_bytes: bytes | None = None) -> tuple[int, str, str]:
        raise OSError("exec format error")

    packager2 = EditcapPackager(editcap_bin="/usr/bin/editcap", tshark_bin=None, cmd_runner=oserr_runner)
    result2 = packager2.package(raw_plain, tmp_path / "002_oserr", keylog_path=None, inject_tls_keys=False)
    assert result2.pcap_path == tmp_path / "002_oserr.pcap"
    assert result2.pcap_path.is_file()
    assert len(result2.warnings) == 1


@pytest.mark.unit
def test_parse_pcap_marker_options_rejects_unknown_kwargs_positional_args_and_parses_string_bool() -> None:
    from gwtest.capture import parse_pcap_marker_options

    with pytest.raises(ConfigError, match="Unsupported"):
        parse_pcap_marker_options({"bpf_filter": "port 443"})

    with pytest.raises(ConfigError, match="positional"):
        parse_pcap_marker_options({}, args=("port 443",))

    opts = parse_pcap_marker_options({"inject_tls_keys": "false"})
    assert opts.inject_tls_keys is False


@pytest.mark.unit
def test_capture_config_rejects_non_numeric_snaplen_or_timing_and_guards_empty_pcap_dir(tmp_path: Path) -> None:
    bad_snaplen = tmp_path / "bad_snap.yaml"
    bad_snaplen.write_text("mode: mock\npcap:\n  snaplen: null\n", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_runtime_config(profile=str(bad_snaplen), project_root=tmp_path, environ={})

    bad_timing = tmp_path / "bad_time.yaml"
    bad_timing.write_text("mode: mock\npcap:\n  drain_wait_s: fast\n", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_runtime_config(profile=str(bad_timing), project_root=tmp_path, environ={})

    valid_profile = tmp_path / "ok.yaml"
    valid_profile.write_text("mode: mock\n", encoding="utf-8")
    empty_dir_cfg = load_runtime_config(
        profile=str(valid_profile),
        project_root=tmp_path,
        environ={"GWTEST_PCAP_BPF": ""},
        cli_overrides={"pcap_dir": ""},
    )
    assert empty_dir_cfg.capture.output_dir == tmp_path / "artifacts" / "captures"
    assert empty_dir_cfg.capture.bpf_filter == ""


@pytest.mark.unit
def test_keylog_session_still_rejects_self_signed_cert_when_verify_tls_true(tmp_path: Path) -> None:
    from gwtest import GwTestError
    from gwtest.core.transport import HttpTransport

    cert = tmp_path / "cert.pem"
    key = tmp_path / "key.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=127.0.0.1",
        ],
        check=True,
        capture_output=True,
    )

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.end_headers()

        def log_message(self, fmt: str, *args: object) -> None:
            pass

    server = HTTPServer(("127.0.0.1", 0), _Handler)
    srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_ctx.load_cert_chain(certfile=str(cert), keyfile=str(key))
    server.socket = srv_ctx.wrap_socket(server.socket, server_side=True)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        conn = ConnectionConfig(base_url=f"https://127.0.0.1:{port}", verify_tls=True, netns=None)
        transport = HttpTransport(conn, ssl_keylog_file=tmp_path / "verify_true.keylog")
        try:
            with pytest.raises(GwTestError):
                transport.request("GET", "/ping")
        finally:
            transport.close()
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.unit
def test_editcap_packager_renames_kept_keylog_on_fallback_and_keep_raw_and_handles_plaintext_pcapng(
    tmp_path: Path,
) -> None:
    from gwtest.capture.packaging import EditcapPackager

    # 1. editcap non-zero exit fallback renames staging keylog -> <stem>.keylog
    raw1 = tmp_path / ".staging_abc_primary.pcap"
    kl1 = tmp_path / ".staging_abc.keylog"
    raw1.write_bytes(b"raw1")
    kl1.write_text("CLIENT_RANDOM aa bb\n", encoding="utf-8")

    def fail_editcap(argv: list[str], stdin_bytes: bytes | None = None) -> tuple[int, str, str]:
        return (1, "", "unsupported secret type")

    p1 = EditcapPackager(editcap_bin="/usr/bin/editcap", tshark_bin=None, cmd_runner=fail_editcap)
    r1 = p1.package(raw1, tmp_path / "001_fail", keylog_path=kl1, inject_tls_keys=True)
    assert r1.pcap_path == tmp_path / "001_fail.pcap"
    assert (tmp_path / "001_fail.keylog").is_file()
    assert not kl1.exists()
    assert any("001_fail.keylog" in w for w in r1.warnings)

    # 2. keep_raw_artifacts=True renames raw .pcap and .keylog to clean non-hidden names
    raw2 = tmp_path / ".staging_def_primary.pcap"
    kl2 = tmp_path / ".staging_def.keylog"
    raw2.write_bytes(b"raw2")
    kl2.write_text("CLIENT_RANDOM cc dd\n", encoding="utf-8")

    def ok_editcap(argv: list[str], stdin_bytes: bytes | None = None) -> tuple[int, str, str]:
        Path(argv[-1]).write_bytes(b"pcapng2")
        return (0, "", "")

    p2 = EditcapPackager(editcap_bin="/usr/bin/editcap", tshark_bin=None, cmd_runner=ok_editcap)
    r2 = p2.package(raw2, tmp_path / "002_keep", keylog_path=kl2, inject_tls_keys=True, keep_raw_artifacts=True)
    assert r2.pcap_path == tmp_path / "002_keep.pcapng"
    assert r2.tls_decrypted is True
    assert (tmp_path / "002_keep.pcap").is_file()
    assert (tmp_path / "002_keep.keylog").is_file()
    assert not raw2.exists() and not kl2.exists()

    # 3. inject_tls_keys=False converts via editcap -F pcapng
    raw3 = tmp_path / ".staging_ghi_primary.pcap"
    raw3.write_bytes(b"raw3")
    seen_cmds: list[list[str]] = []

    def record_editcap(argv: list[str], stdin_bytes: bytes | None = None) -> tuple[int, str, str]:
        seen_cmds.append(argv)
        Path(argv[-1]).write_bytes(b"pcapng3")
        return (0, "", "")

    p3 = EditcapPackager(editcap_bin="/usr/bin/editcap", tshark_bin=None, cmd_runner=record_editcap)
    r3 = p3.package(raw3, tmp_path / "003_plain", keylog_path=None, inject_tls_keys=False)
    assert r3.pcap_path == tmp_path / "003_plain.pcapng"
    assert r3.tls_decrypted is False
    assert ["-F", "pcapng"] == seen_cmds[0][1:3]


@pytest.mark.unit
def test_manager_empty_bpf_unfiltered_run_id_collision_sync_and_signal_group_timeout_guard(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from gwtest.capture import CaptureMarkerOptions, EditcapPackager, PcapCaptureManager
    from gwtest.capture.runner import SubprocessTcpdumpRunner

    # 1. Manager passes bpf=None (unfiltered) when config or marker sets bpf=""
    runner = _FakeRunner()
    mgr = PcapCaptureManager(
        CaptureConfig(mode="all", output_dir=tmp_path / "caps", netns="ns-pc", bpf_filter=""),
        runtime_mode="live",
        base_url="https://192.168.1.1",
        runner=runner,
        packager=EditcapPackager(editcap_bin=None, tshark_bin=None),
    )
    # Pre-create the initial run_id directory to trigger collision suffix (_1)
    (tmp_path / "caps" / mgr.manifest.run_id).mkdir(parents=True, exist_ok=True)
    h1 = mgr.start_test_capture("tests/api/a.py::test_cfg_unfiltered", has_marker=False, is_unit_test=False)
    assert h1 is not None
    assert runner.started[-1]["bpf"] is None
    assert mgr.run_dir is not None
    assert mgr.manifest.run_id == mgr.run_dir.name
    assert mgr.manifest.run_id.endswith("_1")
    mgr.finish_test_capture(h1, outcome="passed", duration_s=0.1)

    # Marker bpf="" overrides auto-derived default on a manager with bpf_filter=None
    mgr2 = PcapCaptureManager(
        CaptureConfig(mode="all", output_dir=tmp_path / "caps2", netns="ns-pc", bpf_filter=None),
        runtime_mode="live",
        base_url="https://192.168.1.1",
        runner=runner,
        packager=EditcapPackager(editcap_bin=None, tshark_bin=None),
    )
    h2 = mgr2.start_test_capture(
        "tests/api/a.py::test_marker_unfiltered",
        has_marker=True,
        is_unit_test=False,
        marker_options=CaptureMarkerOptions(bpf=""),
    )
    assert h2 is not None
    assert runner.started[-1]["bpf"] is None
    mgr2.finish_test_capture(h2, outcome="passed", duration_s=0.1)

    # 2. SubprocessTcpdumpRunner._signal_group swallows TimeoutExpired/OSError safely
    def _timeout_run(*args: object, **kwargs: object) -> object:
        raise subprocess.TimeoutExpired(cmd=["sudo", "-n", "kill"], timeout=3.0)

    monkeypatch.setattr(subprocess, "run", _timeout_run)
    SubprocessTcpdumpRunner()._signal_group(99999, "TERM", uses_sudo=True)
