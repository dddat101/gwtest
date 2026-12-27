"""Service domain resource package (template: diagnostics.ping)."""

from __future__ import annotations

from typing import Mapping, Optional

from gwtest.core import ApiResponse, AuthStrategy, EndpointRegistry, HttpTransport, SchemaValidator

from ..base import ResourceClient
from .diagnostics import (
    DiagnosticsResource,
    PingRequest,
    PingResource,
    PingResult,
    compute_ping_poll_timeout,
    extract_ip_address_used,
    extract_messages,
)


class ServiceResource(ResourceClient):
    """Aggregate service resource exposing client.service.diagnostics.ping and aliases."""

    def __init__(
        self,
        transport: HttpTransport,
        endpoints: EndpointRegistry,
        auth: AuthStrategy,
        validator: SchemaValidator,
    ) -> None:
        super().__init__(transport, endpoints, auth, validator)
        self.diagnostics = DiagnosticsResource(transport, endpoints, auth, validator)

    def diagnostics_ping_stop(self) -> ApiResponse:
        return self.diagnostics.ping.stop()

    def run_ping_until_complete(
        self,
        request: PingRequest | Mapping[str, object],
        *,
        poll_interval_s: Optional[float] = None,
        poll_timeout_s: Optional[float] = None,
        validate_schema: bool = True,
    ) -> tuple[PingResult, list[ApiResponse]]:
        return self.diagnostics.ping.run_until_complete(
            request,
            poll_interval_s=poll_interval_s,
            poll_timeout_s=poll_timeout_s,
            validate_schema=validate_schema,
        )


__all__ = [
    "DiagnosticsResource",
    "PingRequest",
    "PingResource",
    "PingResult",
    "ServiceResource",
    "compute_ping_poll_timeout",
    "extract_ip_address_used",
    "extract_messages",
]
