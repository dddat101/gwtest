"""Immutable runtime configuration resolved from profile YAML, env vars, and CLI flags."""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Mapping, Optional

import yaml

from .exceptions import ConfigError

DEFAULT_TOKEN_HEADER = "Access-Token"
DEFAULT_LIVE_NETNS = "ns-pc"


def default_project_root() -> Path:
    """Resolve the gwtest repository root directory."""
    return Path(__file__).resolve().parents[3]


def _parse_bool(value: object, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    text = str(value).strip().lower()
    if text in {"1", "true", "yes", "on"}:
        return True
    if text in {"0", "false", "no", "off", ""}:
        return False
    raise ConfigError(f"Cannot interpret boolean value: {value!r}")


def _optional_str(value: object) -> Optional[str]:
    if value is None:
        return None
    text = str(value).strip()
    return text if text else None


def _parse_float(value: object, field_name: str, *, positive: bool = True) -> float:
    if isinstance(value, bool):
        raise ConfigError(f"Invalid numeric value for '{field_name}': {value!r}")
    try:
        parsed = float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise ConfigError(f"Invalid numeric value for '{field_name}': {value!r}") from exc
    if positive and parsed <= 0:
        raise ConfigError(f"Configuration '{field_name}' must be positive, got {parsed}")
    return parsed


def _parse_int(value: object, field_name: str, *, positive: bool = True) -> int:
    if isinstance(value, bool):
        raise ConfigError(f"Invalid integer value for '{field_name}': {value!r}")
    try:
        parsed = int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise ConfigError(f"Invalid integer value for '{field_name}': {value!r}") from exc
    if positive and parsed <= 0:
        raise ConfigError(f"Configuration '{field_name}' must be positive, got {parsed}")
    return parsed


@dataclass(frozen=True)
class ConnectionConfig:
    """Immutable HTTP/HTTPS connection and authentication configuration."""

    base_url: str = ""
    api_prefix: Optional[str] = None
    username: str = "admin"
    password: str = "admin123"
    verify_tls: bool = False
    timeout_s: float = 10.0
    poll_interval_s: float = 0.5
    poll_timeout_s: float = 30.0
    token_header: str = DEFAULT_TOKEN_HEADER
    netns: Optional[str] = None

    def normalized_base_url(self) -> str:
        return self.base_url.rstrip("/")

    def with_base_url(self, base_url: str) -> ConnectionConfig:
        return replace(self, base_url=base_url)


@dataclass(frozen=True)
class PingTargetsConfig:
    """Immutable network targets for the template diagnostics ping suite."""

    ipv4_reachable: str = "10.10.0.1"
    ipv4_unreachable: Optional[str] = "198.51.100.254"
    hostname_resolvable: Optional[str] = None
    hostname_unresolvable: str = "nonexistent.gwtest.invalid"
    ipv6_reachable: Optional[str] = None


@dataclass(frozen=True)
class DebugConfig:
    """Immutable configuration for HTTP trace capture and optional DUT diagnostics."""

    enabled: bool = False
    transport: str = "ssh"
    host: Optional[str] = None
    port: int = 22
    user: str = "root"
    password: Optional[str] = None
    key_path: Optional[str] = None
    netns: Optional[str] = None
    interface: Optional[str] = None
    serial_dev: str = "/dev/ttyUSB0"
    serial_baud: int = 115200
    serial_user: str = "admin"
    serial_pass: Optional[str] = None
    external_collector: Optional[Path] = None
    output_dir: Path = Path("artifacts/debug")
    trace_buffer_size: int = 20
    timeout_s: float = 15.0
    ping_result_file: str = ""


@dataclass(frozen=True)
class CapturePointConfig:
    """Optional secondary packet capture vantage point (e.g., WAN namespace)."""

    name: str
    netns: Optional[str] = None
    interface: str = "eth0"
    bpf_filter: Optional[str] = None


@dataclass(frozen=True)
class CaptureConfig:
    """Immutable configuration for opt-in per-testcase PCAP packet capture."""

    mode: str = "off"
    output_dir: Path = Path("artifacts/captures")
    netns: Optional[str] = None
    interface: Optional[str] = None
    bpf_filter: Optional[str] = None
    snaplen: int = 0
    inject_tls_keys: bool = True
    startup_wait_s: float = 0.25
    drain_wait_s: float = 0.25
    stop_timeout_s: float = 3.0
    keep_raw_artifacts: bool = False
    extra_points: tuple[CapturePointConfig, ...] = ()


@dataclass(frozen=True)
class RuntimeConfig:
    """Top-level frozen configuration bundle for a gwtest session."""

    mode: str
    project_root: Path
    endpoints_file: Path
    schemas_dir: Path
    connection: ConnectionConfig
    targets: PingTargetsConfig
    debug: DebugConfig
    capture: CaptureConfig = CaptureConfig()

    def is_live(self) -> bool:
        return self.mode == "live"


def _load_yaml_file(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise ConfigError(f"Profile file not found: {path}")
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ConfigError(f"Profile YAML root must be a mapping: {path}")
    return dict(raw)


def _resolve_profile_path(project_root: Path, profile: Optional[str]) -> Path:
    if not profile:
        return project_root / "config" / "profiles" / "mock.yaml"
    candidate = Path(profile)
    if candidate.is_file():
        return candidate.resolve()
    named = project_root / "config" / "profiles" / profile
    if named.is_file():
        return named.resolve()
    if not profile.endswith((".yaml", ".yml")):
        for suffix in (".yaml", ".yml"):
            with_ext = project_root / "config" / "profiles" / f"{profile}{suffix}"
            if with_ext.is_file():
                return with_ext.resolve()
    raise ConfigError(f"Unable to locate profile '{profile}'")


def load_runtime_config(
    *,
    profile: Optional[str] = None,
    project_root: Optional[Path] = None,
    endpoints_file: Optional[Path] = None,
    schemas_dir: Optional[Path] = None,
    cli_overrides: Optional[Mapping[str, object]] = None,
    environ: Optional[Mapping[str, str]] = None,
) -> RuntimeConfig:
    """Build immutable RuntimeConfig with precedence: CLI > Env (GWTEST_*) > Profile YAML > Defaults."""
    root = (project_root or default_project_root()).resolve()
    env = dict(os.environ if environ is None else environ)
    cli = dict(cli_overrides or {})

    selected_profile = (
        _optional_str(cli.get("profile"))
        or _optional_str(profile)
        or _optional_str(env.get("GWTEST_PROFILE"))
    )
    explicit_live_without_profile = (
        selected_profile is None
        and (
            bool(_optional_str(cli.get("dut_url")))
            or bool(_optional_str(env.get("GWTEST_BASE_URL")))
            or str(cli.get("mode") or env.get("GWTEST_MODE") or "").strip().lower() == "live"
        )
    )
    if explicit_live_without_profile:
        profile_path = root / "config" / "profiles" / "<inline-live>"
        raw: dict[str, Any] = {"mode": "live"}
    else:
        profile_path = _resolve_profile_path(root, selected_profile)
        raw = _load_yaml_file(profile_path)

    conn_raw = raw.get("connection") or {}
    targets_raw = raw.get("targets") or {}
    debug_raw = raw.get("debug") or {}
    pcap_raw = raw.get("pcap") or {}
    if (
        not isinstance(conn_raw, dict)
        or not isinstance(targets_raw, dict)
        or not isinstance(debug_raw, dict)
        or not isinstance(pcap_raw, dict)
    ):
        raise ConfigError(
            "Profile sections 'connection', 'targets', 'debug', 'pcap' "
            f"must be mappings: {profile_path}"
        )

    def _pick(
        cli_key: str,
        env_key: str,
        section: Mapping[str, Any],
        yaml_key: str,
        default: Any = None,
    ) -> Any:
        if cli.get(cli_key) is not None:
            return cli[cli_key]
        if env_key in env and env[env_key] != "":
            return env[env_key]
        if yaml_key in section and section[yaml_key] is not None:
            return section[yaml_key]
        return default

    base_url = str(_pick("dut_url", "GWTEST_BASE_URL", conn_raw, "base_url", "") or "")
    raw_mode = str(cli.get("mode") or env.get("GWTEST_MODE") or raw.get("mode") or "mock").strip().lower()
    # Passing an explicit --dut-url or GWTEST_BASE_URL automatically promotes execution to live mode.
    if base_url and raw_mode == "mock" and (cli.get("dut_url") or env.get("GWTEST_BASE_URL")):
        raw_mode = "live"
    if raw_mode not in {"mock", "live"}:
        raise ConfigError(f"Unsupported execution mode '{raw_mode}'; expected 'mock' or 'live'")
    if raw_mode == "live" and not base_url:
        raise ConfigError("Live mode requires 'base_url' (via --dut-url, GWTEST_BASE_URL, or profile YAML)")

    default_poll_interval = 0.03 if raw_mode == "mock" else 0.5
    default_poll_timeout = 10.0 if raw_mode == "mock" else 30.0

    no_netns = _parse_bool(cli.get("no_netns"), False)
    if no_netns:
        resolved_netns: Optional[str] = None
    elif cli.get("netns") is not None:
        resolved_netns = _optional_str(cli.get("netns"))
    elif "GWTEST_NETNS" in env:
        resolved_netns = _optional_str(env.get("GWTEST_NETNS"))
    elif "netns" in conn_raw:
        resolved_netns = _optional_str(conn_raw.get("netns"))
    elif raw_mode == "live" and sys.platform.startswith("linux"):
        resolved_netns = DEFAULT_LIVE_NETNS
    else:
        resolved_netns = None

    if resolved_netns and not sys.platform.startswith("linux"):
        raise ConfigError(
            f"Network namespace '{resolved_netns}' is only supported on Linux (pass --no-netns on {sys.platform})"
        )

    connection = ConnectionConfig(
        base_url=base_url,
        api_prefix=_optional_str(_pick("api_prefix", "GWTEST_API_PREFIX", conn_raw, "api_prefix")),
        username=str(_pick("dut_user", "GWTEST_USERNAME", conn_raw, "username", "admin")),
        password=str(_pick("dut_pass", "GWTEST_PASSWORD", conn_raw, "password", "admin123")),
        verify_tls=_parse_bool(_pick("dut_verify_tls", "GWTEST_VERIFY_TLS", conn_raw, "verify_tls", False)),
        timeout_s=_parse_float(
            _pick("api_timeout", "GWTEST_TIMEOUT_S", conn_raw, "timeout_s", 10.0),
            "connection.timeout_s",
        ),
        poll_interval_s=_parse_float(
            _pick("api_poll_interval", "GWTEST_POLL_INTERVAL_S", conn_raw, "poll_interval_s", default_poll_interval),
            "connection.poll_interval_s",
        ),
        poll_timeout_s=_parse_float(
            _pick("api_poll_timeout", "GWTEST_POLL_TIMEOUT_S", conn_raw, "poll_timeout_s", default_poll_timeout),
            "connection.poll_timeout_s",
        ),
        token_header=str(
            _pick("token_header", "GWTEST_TOKEN_HEADER", conn_raw, "token_header", DEFAULT_TOKEN_HEADER)
        ),
        netns=resolved_netns,
    )

    targets = PingTargetsConfig(
        ipv4_reachable=str(
            _pick("ping_ipv4_target", "GWTEST_PING_IPV4_TARGET", targets_raw, "ipv4_reachable", "10.10.0.1")
        ),
        ipv4_unreachable=_optional_str(
            _pick(
                "ping_ipv4_unreachable",
                "GWTEST_PING_IPV4_UNREACHABLE",
                targets_raw,
                "ipv4_unreachable",
                "198.51.100.254",
            )
        ),
        hostname_resolvable=_optional_str(
            _pick("ping_hostname", "GWTEST_PING_HOSTNAME", targets_raw, "hostname_resolvable")
        ),
        hostname_unresolvable=str(
            _pick(
                "ping_hostname_unresolvable",
                "GWTEST_PING_HOSTNAME_UNRESOLVABLE",
                targets_raw,
                "hostname_unresolvable",
                "nonexistent.gwtest.invalid",
            )
        ),
        ipv6_reachable=_optional_str(
            _pick("ping_ipv6_target", "GWTEST_PING_IPV6_TARGET", targets_raw, "ipv6_reachable")
        ),
    )

    ext_collector_val = _optional_str(
        _pick("debug_collector", "GWTEST_DEBUG_COLLECTOR", debug_raw, "external_collector")
    )
    out_dir_raw = str(
        _pick("debug_output_dir", "GWTEST_DEBUG_OUTPUT_DIR", debug_raw, "output_dir", "artifacts/debug")
    )
    out_dir_path = Path(out_dir_raw)
    if not out_dir_path.is_absolute():
        out_dir_path = root / out_dir_path

    debug_transport = str(
        _pick("dut_transport", "GWTEST_DEBUG_TRANSPORT", debug_raw, "transport", "ssh")
    ).strip().lower()
    if debug_transport not in {"ssh", "serial", "external"}:
        raise ConfigError(f"Unsupported debug transport '{debug_transport}'")

    debug_netns = (
        None
        if no_netns
        else (
            _optional_str(_pick("dut_netns", "GWTEST_DEBUG_NETNS", debug_raw, "netns"))
            or resolved_netns
        )
    )

    if _parse_bool(cli.get("no_dut_debug"), False):
        debug_enabled = False
    else:
        debug_enabled = _parse_bool(
            _pick("dut_debug", "GWTEST_DEBUG_ENABLED", debug_raw, "enabled", False)
        )

    debug = DebugConfig(
        enabled=debug_enabled,
        transport=debug_transport,
        host=_optional_str(_pick("dut_ssh_host", "GWTEST_DEBUG_HOST", debug_raw, "host")),
        port=_parse_int(_pick("dut_ssh_port", "GWTEST_DEBUG_PORT", debug_raw, "port", 22), "debug.port"),
        user=str(_pick("dut_ssh_user", "GWTEST_DEBUG_USER", debug_raw, "user", "root")),
        password=_optional_str(_pick("dut_ssh_pass", "GWTEST_DEBUG_PASS", debug_raw, "password")),
        key_path=_optional_str(_pick("dut_ssh_key", "GWTEST_DEBUG_KEY", debug_raw, "key_path")),
        netns=debug_netns,
        interface=_optional_str(_pick("dut_iface", "GWTEST_DEBUG_IFACE", debug_raw, "interface")),
        serial_dev=str(_pick("dut_serial_dev", "GWTEST_SERIAL_DEV", debug_raw, "serial_dev", "/dev/ttyUSB0")),
        serial_baud=_parse_int(
            _pick("dut_serial_baud", "GWTEST_SERIAL_BAUD", debug_raw, "serial_baud", 115200),
            "debug.serial_baud",
        ),
        serial_user=str(_pick("dut_serial_user", "GWTEST_SERIAL_USER", debug_raw, "serial_user", "admin")),
        serial_pass=_optional_str(_pick("dut_serial_pass", "GWTEST_SERIAL_PASS", debug_raw, "serial_pass")),
        external_collector=Path(ext_collector_val) if ext_collector_val else None,
        output_dir=out_dir_path,
        trace_buffer_size=_parse_int(
            _pick("trace_buffer_size", "GWTEST_TRACE_BUFFER_SIZE", debug_raw, "trace_buffer_size", 20),
            "debug.trace_buffer_size",
        ),
        timeout_s=_parse_float(
            _pick("debug_timeout", "GWTEST_DEBUG_TIMEOUT_S", debug_raw, "timeout_s", 15.0),
            "debug.timeout_s",
        ),
        ping_result_file=str(
            _pick("ping_result_file", "GWTEST_PING_RESULT_FILE", debug_raw, "ping_result_file", "")
        ),
    )

    pcap_mode = str(_pick("pcap", "GWTEST_PCAP_MODE", pcap_raw, "mode", "off")).strip().lower()
    if pcap_mode not in {"off", "all", "marked", "failed"}:
        raise ConfigError(
            f"Unsupported pcap capture mode '{pcap_mode}'; expected 'off', 'all', 'marked', or 'failed'"
        )

    pcap_out_raw = (
        _optional_str(_pick("pcap_dir", "GWTEST_PCAP_DIR", pcap_raw, "output_dir", "artifacts/captures"))
        or "artifacts/captures"
    )
    pcap_out_path = Path(pcap_out_raw)
    if not pcap_out_path.is_absolute():
        pcap_out_path = root / pcap_out_path

    pcap_netns = (
        None
        if no_netns
        else (
            _optional_str(_pick("pcap_netns", "GWTEST_PCAP_NETNS", pcap_raw, "netns"))
            or resolved_netns
        )
    )
    if pcap_netns and not sys.platform.startswith("linux"):
        raise ConfigError(f"PCAP capture netns '{pcap_netns}' is only supported on Linux")

    pcap_iface = _optional_str(_pick("pcap_iface", "GWTEST_PCAP_IFACE", pcap_raw, "interface"))

    if cli.get("pcap_bpf") is not None:
        pcap_bpf: Optional[str] = str(cli["pcap_bpf"]).strip()
    elif "GWTEST_PCAP_BPF" in env:
        pcap_bpf = str(env["GWTEST_PCAP_BPF"]).strip()
    elif "bpf_filter" in pcap_raw and pcap_raw["bpf_filter"] is not None:
        pcap_bpf = str(pcap_raw["bpf_filter"]).strip()
    else:
        pcap_bpf = None

    if _parse_bool(cli.get("no_pcap_tls_keys"), False):
        pcap_inject_tls_keys = False
    else:
        pcap_inject_tls_keys = _parse_bool(
            _pick("pcap_inject_tls_keys", "GWTEST_PCAP_INJECT_TLS_KEYS", pcap_raw, "inject_tls_keys", True),
            True,
        )

    try:
        pcap_snaplen = int(pcap_raw.get("snaplen", 0))
        pcap_startup_wait = float(pcap_raw.get("startup_wait_s", 0.25))
        pcap_drain_wait = float(pcap_raw.get("drain_wait_s", 0.25))
        pcap_stop_timeout = float(pcap_raw.get("stop_timeout_s", 3.0))
    except (TypeError, ValueError) as exc:
        raise ConfigError(f"Invalid numeric value in profile 'pcap' settings: {exc}") from exc
    if pcap_snaplen < 0 or pcap_startup_wait < 0 or pcap_drain_wait < 0 or pcap_stop_timeout < 0:
        raise ConfigError("PCAP snaplen and timing settings must be non-negative")

    raw_extra_points = pcap_raw.get("extra_points") or []
    if not isinstance(raw_extra_points, list):
        raise ConfigError("Profile section 'pcap.extra_points' must be a list")
    parsed_extra_points: list[CapturePointConfig] = []
    for item in raw_extra_points:
        if not isinstance(item, dict):
            raise ConfigError("Each entry in 'pcap.extra_points' must be a mapping")
        pt_name = _optional_str(item.get("name"))
        if not pt_name:
            raise ConfigError("Each entry in 'pcap.extra_points' requires a non-empty 'name'")
        pt_netns = _optional_str(item.get("netns"))
        pt_iface = str(item.get("interface") or "eth0").strip() or "eth0"
        pt_bpf = str(item["bpf_filter"]).strip() if item.get("bpf_filter") is not None else None
        parsed_extra_points.append(
            CapturePointConfig(name=pt_name, netns=pt_netns, interface=pt_iface, bpf_filter=pt_bpf)
        )

    capture = CaptureConfig(
        mode=pcap_mode,
        output_dir=pcap_out_path,
        netns=pcap_netns,
        interface=pcap_iface,
        bpf_filter=pcap_bpf,
        snaplen=pcap_snaplen,
        inject_tls_keys=pcap_inject_tls_keys,
        startup_wait_s=pcap_startup_wait,
        drain_wait_s=pcap_drain_wait,
        stop_timeout_s=pcap_stop_timeout,
        keep_raw_artifacts=_parse_bool(pcap_raw.get("keep_raw_artifacts"), False),
        extra_points=tuple(parsed_extra_points),
    )

    if endpoints_file is not None:
        resolved_endpoints = endpoints_file
    elif cli.get("endpoints_file") is not None:
        ep_candidate = Path(str(cli["endpoints_file"]))
        resolved_endpoints = (
            ep_candidate
            if ep_candidate.is_absolute() or ep_candidate.is_file()
            else (root / ep_candidate)
        )
    else:
        resolved_endpoints = root / "config" / "endpoints.yaml"
    resolved_schemas = schemas_dir or (root / "schemas")

    return RuntimeConfig(
        mode=raw_mode,
        project_root=root,
        endpoints_file=resolved_endpoints.resolve(),
        schemas_dir=resolved_schemas.resolve(),
        connection=connection,
        targets=targets,
        debug=debug,
        capture=capture,
    )
