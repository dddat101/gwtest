"""Template suite: asynchronous diagnostics ping lifecycle and contract checks."""

from __future__ import annotations

import pytest

from gwtest import GatewayClient, PingRequest, PingTargetsConfig

pytestmark = [pytest.mark.api, pytest.mark.service]


def test_ping_reachable_ipv4_completes_with_valid_schema(
    clean_ping_session: GatewayClient,
    ping_targets: PingTargetsConfig,
) -> None:
    """TC-PING-01: Async polling completes and validates Draft-7 schema on every poll."""
    result, history = clean_ping_session.service.diagnostics.ping.run_until_complete(
        PingRequest(target=ping_targets.ipv4_reachable, count=2, interval=200, size=56)
    )
    assert len(history) >= 1
    assert result.status == "Complete"
    assert result.success_count == 2
    assert result.failure_count == 0
    assert result.messages


def test_ping_unreachable_ipv4_reports_full_loss(
    clean_ping_session: GatewayClient,
    ping_targets: PingTargetsConfig,
) -> None:
    """TC-PING-02: Unreachable IPv4 target completes with zero successful replies."""
    if not ping_targets.ipv4_unreachable:
        pytest.skip("targets.ipv4_unreachable is not configured")
    result, _ = clean_ping_session.service.diagnostics.ping.run_until_complete(
        PingRequest(target=ping_targets.ipv4_unreachable, count=2, interval=200)
    )
    assert result.status == "Complete"
    assert result.success_count == 0
    assert result.failure_count == 2


def test_ping_unresolvable_hostname_reports_error_status_lines(
    clean_ping_session: GatewayClient,
    ping_targets: PingTargetsConfig,
) -> None:
    """TC-PING-03: Unresolvable hostname completes with failureCount matching request count."""
    result, _ = clean_ping_session.service.diagnostics.ping.run_until_complete(
        PingRequest(target=ping_targets.hostname_unresolvable, count=2, interval=200)
    )
    assert result.status == "Complete"
    assert result.success_count == 0
    assert result.failure_count == 2


@pytest.mark.parametrize(
    "payload",
    [
        {"target": ""},
        {"target": "10.10.0.1", "count": 0},
        {"target": "10.10.0.1", "count": 101},
        {"target": "10.10.0.1", "interval": 100},
        {"target": "10.10.0.1", "ipVersion": "ipv5"},
        {"target": "10.10.0.1", "count": True},
    ],
)
def test_ping_rejects_invalid_parameters(
    clean_ping_session: GatewayClient,
    payload: dict[str, object],
) -> None:
    """TC-PING-04: Invalid payloads return HTTP 400 with the standard error envelope."""
    resp = clean_ping_session.service.diagnostics.ping.execute(payload)
    assert resp.status_code == 400
    clean_ping_session.validator.validate_error_envelope(resp.body)


def test_ping_stop_succeeds_idempotently(clean_ping_session: GatewayClient) -> None:
    """TC-PING-05: Calling stop when idle or active returns HTTP 200."""
    assert clean_ping_session.service.diagnostics.ping.stop().status_code == 200
    start_resp = clean_ping_session.service.diagnostics.ping.execute(
        PingRequest(target="10.10.0.1", count=4)
    )
    assert start_resp.status_code == 200
    assert clean_ping_session.service.diagnostics.ping.stop().status_code == 200
