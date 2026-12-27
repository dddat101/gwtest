# Codebase Knowledge Routing Table (Tier 1)

> **Agent Instruction:** Read this table FIRST before searching the source code. Only load the specific domain markdown file needed.

| Domain / Module | Keywords & Symptoms | Knowledge File | Status |
| :--- | :--- | :--- | :--- |
| `template_example` | Reference sample and structure for domain knowledge | `.ai/domains/_template.md` | `[TEMPLATE]` |
| `conventions` | Architectural invariants, multi-transport adapters, ownership, locking & redaction rules | `.ai/conventions.md` | `[ACTIVE]` |
| `core` | Paths: `src/gwtest/client.py src/gwtest/core` (Key symbols: `GatewayClient, RuntimeConfig, load_runtime_config, EndpointRegistry, ChallengeResponseAuth, HttpTransport, NetnsHttpProxy, SchemaValidator, ConfigAdapter, CommandConfigAdapter, SessionLogTee`) | `.ai/domains/core.md` | `[VERIFIED]` |
| `capture` | Paths: `src/gwtest/capture` (Key symbols: `PcapCaptureManager, SubprocessTcpdumpRunner, EditcapPackager, CaptureRunManifest, ActiveCaptureHandle, parse_pcap_marker_options, derive_default_bpf`) | `.ai/domains/capture.md` | `[VERIFIED]` |
| `debug` | Paths: `src/gwtest/debug` (Key symbols: `FailureTriageManager, SshDutCollector, SerialDutCollector, ExternalScriptCollector, DutProcessProbe, build_ping_triage_command, extract_marked_result`) | `.ai/domains/debug.md` | `[VERIFIED]` |
| `resources` | Paths: `src/gwtest/resources` (Key symbols: `ResourceClient, GatewayResource, AuthResource, ServiceResource, DiagnosticsResource, PingResource, PingRequest, PingResult, SystemCliResource, SystemConfigState`) | `.ai/domains/resources.md` | `[VERIFIED]` |
| `mock` | Paths: `src/gwtest/mock` (Key symbols: `MockGatewayServer, GatewayMockDomain, AuthMockHandler, ServiceMockDomain, PingMockHandler, MockCliExecutor`) | `.ai/domains/mock.md` | `[VERIFIED]` |
| `test-harness` | Paths: `tests/conftest.py tests/api tests/cli tests/unit` (Key symbols: `pytest_addoption, pytest_runtest_makereport, runtime_config, mock_server, mock_cli_executor, api_client, authed_client, config_adapter, system_cli, triage_manager, test_pcap_capture`) | `.ai/domains/test-harness.md` | `[VERIFIED]` |
