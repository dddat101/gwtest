"""Template suite: challenge-response authentication and session lifecycle."""

from __future__ import annotations

import pytest

from gwtest import GatewayClient, PingRequest, derive_login_password

pytestmark = [pytest.mark.api, pytest.mark.gateway]


def test_auth_challenge_login_and_logout_lifecycle(api_client: GatewayClient) -> None:
    """TC-AUTH-01: Fetch salt, login, access protected route, logout, and verify token invalidation."""
    token = api_client.gateway.auth.login()
    assert token

    resp = api_client.service.diagnostics.ping.stop()
    assert resp.status_code == 200

    logout_resp = api_client.gateway.auth.logout()
    assert logout_resp.status_code == 200
    assert api_client.access_token is None

    # Re-sending the revoked token must fail authentication.
    stale_resp = api_client.service.diagnostics.ping.execute(
        PingRequest(target="10.10.0.1"),
        authenticated=False,
        headers={api_client.config.token_header: token},
    )
    assert stale_resp.status_code == 401
    api_client.validator.validate_error_envelope(stale_resp.body)


def test_auth_rejects_invalid_credentials(api_client: GatewayClient) -> None:
    """TC-AUTH-02: Wrong password returns an error envelope matching common/error.json."""
    auth_resp = api_client.gateway.auth.get_login_auth_raw()
    assert auth_resp.status_code == 200
    assert auth_resp.body is not None
    api_client.validator.validate("gateway/login_auth_resp.json", auth_resp.body)

    bad_encoded = derive_login_password("definitely-wrong-password", str(auth_resp.body["web_key"]))
    login_resp = api_client.gateway.auth.login_raw(
        {"userName": api_client.config.username, "password": bad_encoded}
    )
    assert login_resp.status_code == 422
    api_client.validator.validate_error_envelope(login_resp.body)


def test_protected_endpoint_rejects_missing_token(api_client: GatewayClient) -> None:
    """TC-AUTH-03: Calling a protected endpoint without a token returns HTTP 401."""
    resp = api_client.service.diagnostics.ping.stop(authenticated=False)
    assert resp.status_code == 401
    api_client.validator.validate_error_envelope(resp.body)
