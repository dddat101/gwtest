"""Service diagnostics ping resource client (start, polling, and stop)."""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Mapping, Optional

from gwtest.core import (
    ApiResponse,
    ApiSchemaError,
    ApiTimeoutError,
    GwTestError,
)

from ...base import ResourceClient
from .common import extract_ip_address_used, extract_messages

_PING_REPLY_WAIT_S = 5.0
_PING_DNS_AND_OVERHEAD_MARGIN_S = 25.0


@dataclass(frozen=True)
class PingRequest:
    """Immutable request parameters for service.diagnostics_ping."""

    target: str
    count: Optional[int] = None
    interval: Optional[int] = None
    size: Optional[int] = None
    ip_version: Optional[str] = None

    def to_payload(self) -> dict[str, object]:
        payload: dict[str, object] = {"target": self.target}
        if self.count is not None:
            payload["count"] = self.count
        if self.interval is not None:
            payload["interval"] = self.interval
        if self.size is not None:
            payload["size"] = self.size
        if self.ip_version is not None:
            payload["ipVersion"] = self.ip_version
        return payload


@dataclass(frozen=True)
class PingResult:
    """Immutable parsed outcome of a completed diagnostics ping cycle."""

    status: str
    ip_address_used: str
    success_count: int
    failure_count: int
    messages: tuple[str, ...]
    raw_body: dict[str, Any]
    poll_count: int
    elapsed_s: float


def compute_ping_poll_timeout(
    payload: Mapping[str, object],
    base_timeout_s: float,
    *,
    explicit_timeout_s: Optional[float] = None,
) -> float:
    """Compute effective polling deadline accounting for count, rounded interval, -W wait, and DNS margin.

    Honors explicit_timeout_s verbatim and preserves sub-second base timeouts used by timeout unit tests.
    """
    if explicit_timeout_s is not None:
        return explicit_timeout_s
    if base_timeout_s < 1.0:
        return base_timeout_s

    raw_count = payload.get("count", 4)
    raw_interval = payload.get("interval", 1000)
    count = (
        raw_count
        if isinstance(raw_count, int) and not isinstance(raw_count, bool) and raw_count > 0
        else 4
    )
    interval_ms = (
        raw_interval
        if isinstance(raw_interval, int) and not isinstance(raw_interval, bool) and raw_interval > 0
        else 1000
    )

    eff_interval_s = max(1.0, float((interval_ms + 500) // 1000))
    expected_ping_s = max(0, count - 1) * eff_interval_s + _PING_REPLY_WAIT_S
    return max(base_timeout_s, expected_ping_s + _PING_DNS_AND_OVERHEAD_MARGIN_S)


class PingResource(ResourceClient):
    """Client methods for /service/diagnostics/ping and /service/diagnostics/ping/stop."""

    def execute(
        self,
        payload: PingRequest | Mapping[str, object],
        *,
        authenticated: Optional[bool] = None,
        headers: Optional[Mapping[str, str]] = None,
        raw_data: Optional[str | bytes] = None,
        method_override: Optional[str] = None,
    ) -> ApiResponse:
        """Invoke service.diagnostics_ping via EndpointRegistry."""
        body: Optional[Mapping[str, object]] = None
        if raw_data is None:
            body = payload.to_payload() if isinstance(payload, PingRequest) else dict(payload)
        return self.call(
            "service.diagnostics_ping",
            json_body=body,
            raw_data=raw_data,
            headers=headers,
            authenticated=authenticated,
            method_override=method_override,
        )

    def stop(
        self,
        *,
        authenticated: Optional[bool] = None,
        headers: Optional[Mapping[str, str]] = None,
        method_override: Optional[str] = None,
    ) -> ApiResponse:
        """Invoke service.diagnostics_ping_stop via EndpointRegistry."""
        return self.call(
            "service.diagnostics_ping_stop",
            json_body={} if method_override is None else None,
            headers=headers,
            authenticated=authenticated,
            method_override=method_override,
        )

    def validate_response(
        self,
        body: Mapping[str, object],
        *,
        require_msg: bool = False,
    ) -> None:
        """Validate a ping response body against the registered response schema."""
        spec = self._endpoints.get("service.diagnostics_ping")
        if spec.resp_schema:
            extra = ("msg",) if require_msg else ()
            self._validator.validate(spec.resp_schema, body, required_extra=extra)

    def run_until_complete(
        self,
        request: PingRequest | Mapping[str, object],
        *,
        poll_interval_s: Optional[float] = None,
        poll_timeout_s: Optional[float] = None,
        validate_schema: bool = True,
    ) -> tuple[PingResult, list[ApiResponse]]:
        """Start an async ping job and poll with identical parameters until completion."""
        payload = request.to_payload() if isinstance(request, PingRequest) else dict(request)
        interval = (
            self._transport.config.poll_interval_s if poll_interval_s is None else poll_interval_s
        )
        timeout = compute_ping_poll_timeout(
            payload,
            self._transport.config.poll_timeout_s,
            explicit_timeout_s=poll_timeout_s,
        )

        started = time.monotonic()
        deadline = started + timeout
        history: list[ApiResponse] = []

        while True:
            resp = self.execute(payload)
            history.append(resp)

            if resp.status_code != 200:
                raise GwTestError(
                    f"Unexpected HTTP {resp.status_code} while polling ping: {resp.raw_text[:200]}"
                )
            if resp.body is None:
                raise ApiSchemaError("Ping endpoint returned empty or non-JSON body")

            status = resp.body.get("status")
            if validate_schema:
                self.validate_response(resp.body, require_msg=(status == "Complete"))

            if status == "Complete":
                result = PingResult(
                    status="Complete",
                    ip_address_used=extract_ip_address_used(resp.body),
                    success_count=int(resp.body["successCount"]),
                    failure_count=int(resp.body["failureCount"]),
                    messages=extract_messages(resp.body),
                    raw_body=dict(resp.body),
                    poll_count=len(history),
                    elapsed_s=time.monotonic() - started,
                )
                return result, history

            if status != "Requested":
                raise GwTestError(
                    f"Ping returned unexpected non-polling status '{status}': {resp.body}"
                )

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ApiTimeoutError(
                    f"Ping did not complete within {timeout:.1f}s after {len(history)} polls "
                    f"(last body: {resp.body})"
                )
            time.sleep(min(interval, remaining))
