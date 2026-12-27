"""Unit tests for gwtest core registry, config precedence, schemas, traces, and debug collectors."""

from __future__ import annotations

import base64
import hashlib
import os
import sys
from pathlib import Path

import pytest

from gwtest import (
    ApiAuthError,
    ApiSchemaError,
    ApiTimeoutError,
    ConfigError,
    ConnectionConfig,
    DebugConfig,
    EndpointNotFoundError,
    EndpointRegistry,
    GatewayClient,
    HttpTraceRecorder,
    PingRequest,
    SchemaValidator,
    StreamBody,
    derive_login_password,
    load_runtime_config,
)
from gwtest.core import (
    DEFAULT_LIVE_NETNS,
    HttpTraceEntry,
    HttpTransport,
    NetnsHttpProxy,
    default_project_root,
    redact_sensitive,
)
from gwtest.debug import (
    CommandOutput,
    ExternalScriptCollector,
    FailureTriageManager,
    SshDutCollector,
    build_ping_triage_command,
    triage_command_for_nodeid,
)
from gwtest.mock import MockGatewayServer
from gwtest.resources import compute_ping_poll_timeout, extract_ip_address_used

pytestmark = pytest.mark.unit


def test_endpoint_registry_resolves_prefix_and_path_templates(tmp_path: Path) -> None:
    endpoints_yaml = tmp_path / "endpoints.yaml"
    endpoints_yaml.write_text(
        "\n".join(
            [
                'api_prefix: "/api/v1"',
                "endpoints:",
                "  network.wan_item:",
                '    method: "PUT"',
                '    path: "/network/wan/{id}/{mode}"',
                "    auth_required: true",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    registry = EndpointRegistry.from_yaml(endpoints_yaml)
    assert registry.resolve_path("network.wan_item", {"id": 1, "mode": "ipv4"}) == "/api/v1/network/wan/1/ipv4"

    v2 = EndpointRegistry.from_yaml(endpoints_yaml, api_prefix_override="/api/v2")
    assert v2.resolve_path("network.wan_item", {"id": 2, "mode": "ipv6"}) == "/api/v2/network/wan/2/ipv6"

    matched = v2.match("PUT", "/api/v2/network/wan/2/ipv6?foo=1")
    assert matched is not None
    spec, params = matched
    assert spec.name == "network.wan_item"
    assert params == {"id": "2", "mode": "ipv6"}
    assert v2.path_exists_for_other_method("/api/v2/network/wan/2/ipv6", "GET")

    with pytest.raises(ConfigError):
        registry.resolve_path("network.wan_item", {"id": 1})
    with pytest.raises(EndpointNotFoundError):
        registry.get("nonexistent.endpoint")


def test_config_precedence_cli_over_env_over_profile_yaml(tmp_path: Path) -> None:
    profile = tmp_path / "custom.yaml"
    profile.write_text(
        "\n".join(
            [
                'mode: "live"',
                "connection:",
                '  base_url: "https://192.168.10.1"',
                '  username: "yaml_user"',
                '  password: "yaml_pass"',
                "  timeout_s: 8.0",
                "targets:",
                '  ipv4_reachable: "10.10.0.1"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    cfg = load_runtime_config(
        profile=str(profile),
        project_root=default_project_root(),
        environ={
            "GWTEST_USERNAME": "env_user",
            "GWTEST_PASSWORD": "env_pass",
            "GWTEST_PING_IPV4_TARGET": "10.20.0.1",
        },
        cli_overrides={
            "dut_user": "cli_user",
            "dut_url": "https://192.168.99.1",
        },
    )
    assert cfg.is_live()
    assert cfg.connection.base_url == "https://192.168.99.1"
    assert cfg.connection.username == "cli_user"
    assert cfg.connection.password == "env_pass"
    assert cfg.connection.timeout_s == 8.0
    assert cfg.targets.ipv4_reachable == "10.20.0.1"


def test_derive_login_password_matches_pbkdf2_sha512_base64() -> None:
    salt = "b" * 128
    expected_hex = hashlib.pbkdf2_hmac("sha512", b"pw123", salt.encode("utf-8"), 2048, dklen=32).hex()
    expected_b64 = base64.b64encode(expected_hex.encode("ascii")).decode("ascii")
    assert derive_login_password("pw123", salt) == expected_b64

    with pytest.raises(ApiAuthError):
        derive_login_password("pw123", "")


def test_schema_validator_loads_external_json_files_and_validates() -> None:
    validator = SchemaValidator(default_project_root() / "schemas")
    validator.validate(
        "service/diagnostics_ping_resp.json",
        {
            "status": "Complete",
            "IpAddressUsed": "10.10.0.1",
            "successCount": 2,
            "failureCount": 0,
            "msg": ["PING 10.10.0.1 (10.10.0.1): 56 data bytes"],
        },
        required_extra=("msg",),
    )
    validator.validate_error_envelope(
        {"error": {"code": 400, "type": "invalid_parameter", "message": "Invalid"}}
    )

    with pytest.raises(ApiSchemaError):
        validator.validate(
            "service/diagnostics_ping_resp.json",
            {"status": "Complete", "IpAddressUsed": "10.10.0.1", "successCount": 1, "failureCount": 0},
            required_extra=("msg",),
        )


def test_http_trace_redacts_credentials_and_tokens() -> None:
    redacted = redact_sensitive(
        {
            "userName": "admin",
            "password": "secret-password",
            "nested": {"Access-Token": "tok-123", "target": "10.10.0.1"},
        }
    )
    assert redacted["password"] == "<REDACTED>"
    assert redacted["nested"]["Access-Token"] == "<REDACTED>"
    assert redacted["nested"]["target"] == "10.10.0.1"

    recorder = HttpTraceRecorder(max_entries=2)
    recorder.record(
        HttpTraceEntry(
            method="POST",
            url="http://127.0.0.1/api/v1/service/diagnostics/ping",
            req_headers={"Access-Token": "<REDACTED>"},
            req_body={"target": "10.10.0.1"},
            status_code=200,
            resp_body={"status": "Requested"},
            elapsed_s=0.012,
        )
    )
    rendered = recorder.format_text()
    assert "POST http://127.0.0.1/api/v1/service/diagnostics/ping -> HTTP 200" in rendered
    assert "<REDACTED>" in rendered


def test_ssh_collector_keeps_password_out_of_argv_and_triage_writes_artifact(tmp_path: Path) -> None:
    cfg = DebugConfig(
        enabled=True,
        transport="ssh",
        host="192.168.1.1",
        port=2222,
        user="root",
        password="super-secret-password",
        netns="ns-pc",
        output_dir=tmp_path / "debug_out",
    )
    collector = SshDutCollector(cfg)
    env = collector.build_env(base_env={})
    assert env["SSHPASS"] == "super-secret-password"

    key_cfg = DebugConfig(
        enabled=True,
        transport="ssh",
        host="192.168.1.1",
        port=2222,
        user="root",
        key_path="/tmp/fake_key",
        netns="ns-pc",
        output_dir=tmp_path / "debug_out",
    )
    argv = SshDutCollector(key_cfg).build_argv("uptime")
    expected_prefix = (
        ["sudo", "-n", "ip", "netns", "exec", "ns-pc"]
        if hasattr(os, "geteuid") and os.geteuid() != 0
        else ["ip", "netns", "exec", "ns-pc"]
    )
    assert argv[: len(expected_prefix)] == expected_prefix
    assert "-i" in argv and "/tmp/fake_key" in argv
    assert "super-secret-password" not in argv

    class _FakeCollector:
        def run_command(self, remote_cmd: str) -> CommandOutput:
            assert "PING PROCESSES" in remote_cmd
            return CommandOutput(return_code=0, stdout="mock-dut-ps-output", stderr="")

    recorder = HttpTraceRecorder()
    recorder.record(
        HttpTraceEntry(
            method="POST",
            url="https://192.168.1.1/api/v1/service/diagnostics/ping",
            req_headers={},
            req_body={"target": "10.10.0.1"},
            status_code=500,
            resp_body={"error": {"code": 500, "type": "internal", "message": "boom"}},
            elapsed_s=0.05,
        )
    )
    manager = FailureTriageManager(cfg, collector=_FakeCollector())
    artifact = manager.collect_failure_bundle(
        "tests/api/service/test_diagnostics_ping.py::test_example",
        trace_recorder=recorder,
        failure_text="AssertionError: expected 200",
        collect_dut=True,
    )
    assert artifact.dut_captured
    assert artifact.artifact_path.is_file()
    content = artifact.artifact_path.read_text(encoding="utf-8")
    assert "mock-dut-ps-output" in content
    assert "AssertionError: expected 200" in content
    assert "HTTP 500" in content
    assert "PING PROCESSES" in triage_command_for_nodeid("test_diagnostics_ping")
    assert "RESULT FILE" not in triage_command_for_nodeid("test_diagnostics_ping")
    assert "/tmp/custom.txt" in triage_command_for_nodeid(
        "test_diagnostics_ping",
        ping_result_file="/tmp/custom.txt",
    )


def test_client_raises_timeout_when_ping_exceeds_deadline() -> None:
    runtime = load_runtime_config(
        project_root=default_project_root(),
        environ={},
        cli_overrides={"api_poll_interval": 0.02, "api_poll_timeout": 0.08},
    )
    with MockGatewayServer(runtime) as server:
        conn = runtime.connection.with_base_url(server.base_url)
        with GatewayClient.from_runtime_config(runtime, connection_override=conn) as client:
            client.gateway.login()
            with pytest.raises(ApiTimeoutError):
                client.service.run_ping_until_complete(PingRequest(target="10.10.0.1", count=20))
            client.service.diagnostics_ping_stop()
            client.gateway.logout()


def test_live_config_defaults_netns_to_ns_pc_and_supports_overrides() -> None:
    live_default = load_runtime_config(
        project_root=default_project_root(),
        environ={},
        cli_overrides={"dut_url": "https://192.168.1.1"},
    )
    assert live_default.is_live()
    assert live_default.connection.poll_interval_s == 0.5
    assert live_default.connection.poll_timeout_s == 30.0
    assert live_default.targets.hostname_resolvable is None
    assert live_default.targets.ipv4_unreachable == "198.51.100.254"
    if sys.platform.startswith("linux"):
        assert live_default.connection.netns == DEFAULT_LIVE_NETNS
        assert live_default.debug.netns == DEFAULT_LIVE_NETNS

    custom_ns = load_runtime_config(
        project_root=default_project_root(),
        environ={},
        cli_overrides={"dut_url": "https://192.168.1.1", "netns": "ns-wan"},
    )
    assert custom_ns.connection.netns == "ns-wan"
    assert custom_ns.debug.netns == "ns-wan"

    host_only = load_runtime_config(
        project_root=default_project_root(),
        environ={},
        cli_overrides={"dut_url": "https://192.168.1.1", "no_netns": True},
    )
    assert host_only.connection.netns is None
    assert host_only.debug.netns is None

    mock_cfg = load_runtime_config(project_root=default_project_root(), environ={})
    assert not mock_cfg.is_live()
    assert mock_cfg.connection.netns is None


def test_netns_http_proxy_worker_executes_requests_roundtrip() -> None:
    runtime = load_runtime_config(project_root=default_project_root(), environ={})
    with MockGatewayServer(runtime) as server:
        conn = runtime.connection.with_base_url(server.base_url)
        proxy = NetnsHttpProxy(
            "ns-pc",
            command_override=[sys.executable, "-m", "gwtest.core.netns_worker"],
        )
        transport = HttpTransport(conn, netns_proxy=proxy)
        try:
            resp = transport.request("GET", "/api/v1/gateway/users/login/auth")
            assert resp.status_code == 200
            assert resp.body is not None
            assert isinstance(resp.body.get("web_key"), str)
            assert len(transport.trace.entries()) == 1
        finally:
            transport.close()


def test_compute_ping_poll_timeout_scales_with_count_and_interval() -> None:
    assert compute_ping_poll_timeout({"target": "10.10.0.1"}, 30.0) == 33.0
    assert compute_ping_poll_timeout({"target": "10.10.0.1", "count": 3, "interval": 200}, 30.0) == 32.0
    assert compute_ping_poll_timeout({"target": "10.10.0.1", "count": 50, "interval": 1000}, 30.0) == 79.0
    assert compute_ping_poll_timeout({"target": "10.10.0.1", "count": 10, "interval": 5000}, 30.0) == 75.0
    assert compute_ping_poll_timeout({"target": "10.10.0.1", "count": 50}, 30.0, explicit_timeout_s=5.0) == 5.0
    assert compute_ping_poll_timeout({"target": "10.10.0.1", "count": 20}, 0.08) == 0.08


def test_template_resource_subpackages_work_end_to_end() -> None:
    runtime = load_runtime_config(project_root=default_project_root(), environ={})
    with MockGatewayServer(runtime) as server:
        conn = runtime.connection.with_base_url(server.base_url)
        with GatewayClient.from_runtime_config(runtime, connection_override=conn) as client:
            token = client.gateway.auth.login()
            assert token
            ping_res, _ = client.service.diagnostics.ping.run_until_complete(
                PingRequest(target="10.10.0.1", count=2)
            )
            assert ping_res.status == "Complete"
            assert ping_res.success_count == 2
            assert extract_ip_address_used(ping_res.raw_body) == "10.10.0.1"
            client.gateway.auth.logout()


def test_ping_triage_command_quotes_untrusted_file_path() -> None:
    injected = "/tmp/p.txt'; touch /tmp/pwned; '"
    cmd = build_ping_triage_command(injected)
    # Execute in POSIX `sh -n` syntax check and real `sh -c` with a harmless temp marker
    marker = Path("/tmp/gwtest_should_never_exist_triage_quote_check")
    if marker.exists():
        marker.unlink()
    safe_cmd = build_ping_triage_command(f"/tmp/x'; touch {marker}; '")
    import subprocess

    proc = subprocess.run(["sh", "-c", safe_cmd], capture_output=True, text=True, check=False)
    assert proc.returncode == 0
    assert not marker.exists()
    assert "<absent>" in proc.stdout
    assert "=== PING RESULT FILE (" in cmd


def test_api_prefix_inherits_from_endpoints_yaml_unless_overridden(tmp_path: Path) -> None:
    ep_file = tmp_path / "custom_endpoints.yaml"
    ep_file.write_text(
        "\n".join(
            [
                'api_prefix: "/rest/v9"',
                "endpoints:",
                "  gateway.login_auth:",
                '    method: "GET"',
                '    path: "/gateway/users/login/auth"',
                "    auth_required: false",
                '    resp_schema: "gateway/login_auth_resp.json"',
                "  gateway.login:",
                '    method: "POST"',
                '    path: "/gateway/users/login"',
                "    auth_required: false",
                "  gateway.logout:",
                '    method: "POST"',
                '    path: "/gateway/users/logout"',
                "    auth_required: true",
                "  service.diagnostics_ping:",
                '    method: "POST"',
                '    path: "/service/diagnostics/ping"',
                "    auth_required: true",
                "  service.diagnostics_ping_stop:",
                '    method: "POST"',
                '    path: "/service/diagnostics/ping/stop"',
                "    auth_required: true",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    rt = load_runtime_config(
        project_root=default_project_root(),
        endpoints_file=ep_file,
        environ={},
    )
    assert rt.connection.api_prefix is None
    with MockGatewayServer(rt) as server:
        conn = rt.connection.with_base_url(server.base_url)
        with GatewayClient.from_runtime_config(rt, connection_override=conn) as client:
            assert client.endpoints.api_prefix == "/rest/v9"
            resp = client.gateway.get_login_auth_raw()
            assert resp.status_code == 200


def test_config_rejects_invalid_numeric_values_and_supports_no_dut_debug(tmp_path: Path) -> None:
    profile = tmp_path / "dut.yaml"
    profile.write_text(
        'mode: "live"\nconnection:\n  base_url: "https://192.0.2.1"\ndebug:\n  enabled: true\n',
        encoding="utf-8",
    )
    cfg = load_runtime_config(
        profile=str(profile),
        project_root=default_project_root(),
        environ={},
        cli_overrides={"no_dut_debug": True},
    )
    assert cfg.debug.enabled is False

    with pytest.raises(ConfigError):
        load_runtime_config(
            project_root=default_project_root(),
            environ={"GWTEST_TIMEOUT_S": "not-a-number"},
        )
    with pytest.raises(ConfigError):
        load_runtime_config(
            project_root=default_project_root(),
            environ={"GWTEST_DEBUG_PORT": "-22"},
        )


def test_validator_handles_non_json_bodies_and_uppercase_ip_field() -> None:
    validator = SchemaValidator(default_project_root() / "schemas")
    with pytest.raises(ApiSchemaError, match="expected JSON object"):
        validator.validate_error_envelope(None)
    with pytest.raises(ApiSchemaError, match="expected JSON object"):
        validator.validate("common/error.json", None)

    validator.validate(
        "service/diagnostics_ping_resp.json",
        {
            "status": "Complete",
            "IPAddressUsed": "10.10.0.1",
            "successCount": 1,
            "failureCount": 0,
            "msg": ["ok"],
        },
        required_extra=("msg",),
    )


def test_custom_token_header_redaction_patch_method_stream_body_and_external_collector(
    tmp_path: Path,
) -> None:
    runtime = load_runtime_config(
        project_root=default_project_root(),
        environ={},
        cli_overrides={"token_header": "X-Custom-Session"},
    )
    ep_yaml = tmp_path / "ep.yaml"
    ep_yaml.write_text(
        "\n".join(
            [
                'api_prefix: "/api/v1"',
                "endpoints:",
                "  gateway.login_auth:",
                '    method: "GET"',
                '    path: "/gateway/users/login/auth"',
                "    auth_required: false",
                "  gateway.login:",
                '    method: "POST"',
                '    path: "/gateway/users/login"',
                "    auth_required: false",
                "  gateway.logout:",
                '    method: "POST"',
                '    path: "/gateway/users/logout"',
                "    auth_required: true",
                "  service.diagnostics_ping:",
                '    method: "POST"',
                '    path: "/service/diagnostics/ping"',
                "    auth_required: true",
                "  service.diagnostics_ping_stop:",
                '    method: "POST"',
                '    path: "/service/diagnostics/ping/stop"',
                "    auth_required: true",
                "  custom.patch_item:",
                '    method: "PATCH"',
                '    path: "/custom/item"',
                "    auth_required: false",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    reg = EndpointRegistry.from_yaml(ep_yaml)
    with MockGatewayServer(runtime, endpoints=reg) as server:
        server.register_handler(
            "custom.patch_item",
            lambda body, _params, _tok: (200, {"patched": body.get("name")}),
        )
        conn: ConnectionConfig = runtime.connection.with_base_url(server.base_url)
        transport = HttpTransport(conn)
        try:
            resp = transport.request(
                "PATCH",
                "/api/v1/custom/item",
                json_body={"name": "demo"},
                headers={"X-Custom-Session": "top-secret-session-value"},
            )
            assert resp.status_code == 200
            assert resp.body == {"patched": "demo"}
            trace_txt = transport.trace.format_text()
            assert "top-secret-session-value" not in trace_txt
            assert '"X-Custom-Session": "<REDACTED>"' in trace_txt
        finally:
            transport.close()

    # StreamBody chunked reader coverage
    payload_file = tmp_path / "payload.bin"
    payload_file.write_bytes(b"MIDDLE")
    sb = StreamBody(prefix=b"PRE-", file_path=payload_file, suffix=b"-POST", description="demo")
    assert sb.total_length() == 15
    with sb.open_reader() as reader:
        assert len(reader) == 15
        parts = [reader.read(4), reader.read(6), reader.read(10)]
    assert b"".join(parts) == b"PRE-MIDDLE-POST"

    # ExternalScriptCollector execution coverage
    script = tmp_path / "collector.sh"
    script.write_text('#!/usr/bin/env bash\necho "ext:$2"\n', encoding="utf-8")
    ext_cfg = DebugConfig(
        enabled=True,
        transport="external",
        host="192.0.2.1",
        port=2222,
        user="root",
        password="secret",
        interface="eth0",
        netns="ns-pc",
        external_collector=script,
    )
    ext = ExternalScriptCollector(ext_cfg)
    argv = ext.build_argv("uptime")
    assert "-I" in argv and "eth0" in argv and "-N" in argv
    out = ext.run_command("uptime", base_env=dict(os.environ))
    assert out.return_code == 0
    assert out.stdout.strip() == "ext:uptime"
