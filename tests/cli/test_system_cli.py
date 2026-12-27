"""Template suite: SSH / Serial / CLI command-adapter testing and hybrid REST + CLI flows.

Runs deterministically offline against MockCliExecutor by default, and executes against
a live gateway DUT when invoked with `--profile dut.local` / `--dut-url` and
`--dut-transport ssh|serial|external`.
"""

from __future__ import annotations

from typing import Optional

import pytest

from gwtest import (
    CommandConfigAdapter,
    CommandOutput,
    GatewayClient,
    GwTestError,
    PingRequest,
    SystemCliResource,
)
from gwtest.mock import MockCliExecutor

pytestmark = [pytest.mark.cli, pytest.mark.gateway]


def test_cli_kernel_probe_returns_linux(system_cli: SystemCliResource) -> None:
    """TC-CLI-01: Read-only OS probe via ConfigAdapter.check_run()."""
    kernel = system_cli.get_kernel_name()
    assert kernel == "Linux"


def test_cli_system_config_read_modify_and_restore(system_cli: SystemCliResource) -> None:
    """TC-CLI-02: Snapshot, mutate, verify, and restore gateway config via typed CLI resource."""
    initial = system_cli.get_system_state()
    try:
        set_resp = system_cli.set_config("hostname", "edge-gw-01")
        assert set_resp.ok
        assert system_cli.get_config("hostname") == "edge-gw-01"

        system_cli.set_config("ntp_enabled", "false")
        system_cli.set_config("lan_ip", "192.168.50.1")

        updated = system_cli.get_system_state()
        assert updated.hostname == "edge-gw-01"
        assert updated.lan_ip == "192.168.50.1"
        assert updated.ntp_enabled is False
    finally:
        system_cli.set_config("hostname", initial.hostname)
        system_cli.set_config("lan_ip", initial.lan_ip)
        system_cli.set_config("ntp_enabled", "true" if initial.ntp_enabled else "false")

    restored = system_cli.get_system_state()
    assert restored == initial


@pytest.mark.parametrize(
    ("key", "bad_value"),
    [
        ("lan_ip", "999.999.1.1"),
        ("hostname", "bad host with spaces"),
        ("ntp_enabled", "maybe"),
        ("nonexistent_key", "value"),
    ],
)
def test_cli_rejects_invalid_config_values(
    system_cli: SystemCliResource,
    key: str,
    bad_value: str,
) -> None:
    """TC-CLI-03: Invalid CLI config mutations return non-zero rc and raise GwTestError on check_run."""
    raw = system_cli.set_config(key, bad_value, check=False)
    assert not raw.ok
    assert raw.return_code != 0
    assert raw.stderr.strip()

    with pytest.raises(GwTestError, match=f"rc={raw.return_code}"):
        system_cli.set_config(key, bad_value, check=True)


def test_cli_unknown_command_propagates_nonzero_exit_code(
    config_adapter: CommandConfigAdapter,
) -> None:
    """TC-CLI-04: Unknown binary returns rc=127 via run() and fails loudly via check_run()."""
    out = config_adapter.run("nonexistent_gw_binary --version")
    assert out.return_code == 127
    assert not out.ok

    with pytest.raises(GwTestError, match="rc=127"):
        config_adapter.check_run("nonexistent_gw_binary --version")


def test_cli_custom_command_handler_extension_pattern(
    config_adapter: CommandConfigAdapter,
    mock_cli_executor: Optional[MockCliExecutor],
) -> None:
    """TC-CLI-05: Template showing how to register a custom mock CLI command for new test suites."""
    if mock_cli_executor is None:
        pytest.skip("Custom mock command registration applies only to offline mock mode.")

    def _mock_wifi_ctl(args: list[str]) -> CommandOutput:
        if args == ["status", "wlan0"]:
            return CommandOutput(0, "wlan0: UP channel=36\n", "")
        return CommandOutput(2, "", "usage: wifictl status <iface>\n")

    mock_cli_executor.register_command("wifictl", _mock_wifi_ctl)
    try:
        assert "channel=36" in config_adapter.check_run("wifictl status wlan0")
        bad = config_adapter.run("wifictl invalid")
        assert bad.return_code == 2
    finally:
        mock_cli_executor.unregister_command("wifictl")


def test_hybrid_rest_and_cli_verification_flow(
    clean_ping_session: GatewayClient,
    system_cli: SystemCliResource,
) -> None:
    """TC-CLI-06: Combine REST API actions and SSH/CLI assertions in a single test case."""
    assert system_cli.get_kernel_name() == "Linux"

    ping_result, _ = clean_ping_session.service.diagnostics.ping.run_until_complete(
        PingRequest(target="10.10.0.1", count=2, interval=200)
    )
    assert ping_result.status == "Complete"
    assert ping_result.success_count == 2

    state = system_cli.get_system_state()
    assert state.hostname
    assert state.lan_ip
