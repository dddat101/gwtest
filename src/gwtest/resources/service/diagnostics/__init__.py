"""Service diagnostics template sub-package."""

from __future__ import annotations

from gwtest.core import AuthStrategy, EndpointRegistry, HttpTransport, SchemaValidator

from .common import extract_ip_address_used, extract_messages
from .ping import PingRequest, PingResource, PingResult, compute_ping_poll_timeout


class DiagnosticsResource:
    """Groups service diagnostics resource clients (template: ping)."""

    def __init__(
        self,
        transport: HttpTransport,
        endpoints: EndpointRegistry,
        auth: AuthStrategy,
        validator: SchemaValidator,
    ) -> None:
        self.ping = PingResource(transport, endpoints, auth, validator)


__all__ = [
    "DiagnosticsResource",
    "PingRequest",
    "PingResource",
    "PingResult",
    "compute_ping_poll_timeout",
    "extract_ip_address_used",
    "extract_messages",
]
