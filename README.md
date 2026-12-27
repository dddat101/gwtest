# gwtest

`gwtest` is a standalone, pure-Python `pytest` framework for validating and debugging network gateways. It provides a transport-extensible architecture starting with REST API validation, JSON Schema enforcement, deterministic offline mocks, Linux network namespace routing, per-testcase PCAP capture, and read-only DUT failure triage over SSH, Serial, or external scripts.

## Features

- **Declarative Endpoint Registry:** Define prefixes, routes, HTTP methods, authentication requirements, and Draft-7 JSON Schema bindings in `config/endpoints.yaml`.
- **Pluggable Auth, Resources & Config Adapters:** Extend `AuthStrategy` and `ResourceClient` for REST domains, or wrap SSH, Serial, external scripts, or custom transports behind `ConfigAdapter` / `CommandConfigAdapter`.
- **Deterministic Offline Mock Server:** `MockGatewayServer` routes requests from `config/endpoints.yaml` to modular domain mock handlers for hardware-free testing.
- **Linux Network Namespace Transport:** Live Linux runs default to `--netns ns-pc` via `NetnsHttpProxy` so host networking remains isolated (`--no-netns` runs directly on the host stack).
- **Self-Contained Failure Triage:** Failing tests persist redacted HTTP traces and optionally attach read-only DUT diagnostics via SSH, Serial, or an external collector script.
- **Per-Testcase PCAP Capture:** Opt-in `--pcap=off|all|marked|failed` captures with optional TLS keylog injection via `editcap`.
- **Session Tee Logging:** Pass `-L <path>` / `--gwtest-log <path>` to save ANSI-stripped pytest output and HTTP traces.

## Quickstart

```bash
pip install -e ".[dev]"
pytest -v
```

Run only template API or CLI suites against the built-in offline mocks:

```bash
pytest -m api -v
pytest -m cli -v
```

Run live against a gateway DUT using a local profile:

```bash
cp config/profiles/dut.yaml.example config/profiles/dut.local.yaml
# Edit base_url, credentials, targets, and debug settings in dut.local.yaml
pytest -m api --profile dut.local --dut-debug -v
```

Or pass flags directly (CLI flags override `GWTEST_*` env vars, which override profile YAML):

```bash
pytest -m api -v \
  --dut-url https://192.168.1.1 \
  --dut-user admin --dut-pass <password> \
  --ping-ipv4-target 10.10.0.1 \
  --no-netns
```

## Project Layout

```text
gwtest/
├── config/
│   ├── endpoints.yaml          # Declarative routes, methods, and schema bindings
│   └── profiles/               # mock.yaml and dut.yaml.example
├── schemas/                    # Draft-7 JSON Schemas grouped by domain
├── src/gwtest/
│   ├── capture/                # Per-testcase PCAP capture, manifest, and editcap packaging
│   ├── core/                   # Config, EndpointRegistry, Auth, HttpTransport, NetnsHttpProxy, Validator
│   ├── debug/                  # Failure triage manager + SSH, Serial, External, and /proc collectors
│   ├── mock/                   # Registry-driven mock HTTP server, mock CLI executor, and handlers
│   └── resources/              # Template resource clients (gateway/auth, service/diagnostics/ping, cli/system)
└── tests/
    ├── api/                    # Template REST API test suites (auth, diagnostics/ping)
    ├── cli/                    # Template SSH/Serial/CLI test suite (system CLI + hybrid REST/CLI)
    └── unit/                   # Offline framework unit tests
```

## Adding a New Template / Domain Suite

1. Register endpoints in `config/endpoints.yaml` and add JSON Schemas under `schemas/<domain>/`.
2. Add a resource client inheriting from `ResourceClient` under `src/gwtest/resources/<domain>/` and mount it in `src/gwtest/client.py`.
3. Add a matching mock handler under `src/gwtest/mock/<domain>/` and register it in `src/gwtest/mock/server.py`.
4. Add tests under `tests/api/<domain>/` and mark them with `pytestmark = [pytest.mark.api, ...]`.

## Direct SSH / Serial / External Configuration Testing

Tests can request `config_adapter` or `system_cli` to run gateway inspection and configuration checks across offline mocks (`MockCliExecutor`) or live transports (`--dut-transport ssh|serial|external`) with exit-code verification:

```python
def test_dut_hostname_over_cli(system_cli):
    assert system_cli.get_kernel_name() == "Linux"
    system_cli.set_config("hostname", "edge-gw-01")
    assert system_cli.get_config("hostname") == "edge-gw-01"
```

See `tests/cli/test_system_cli.py` for a complete template covering read/write/restore config flows, negative validation, custom mock command registration (`mock_cli_executor.register_command(...)`), and hybrid REST + CLI tests.

## Configuration Precedence

`CLI flags` > `GWTEST_*` environment variables > profile YAML > built-in defaults.
