"""Template resource packages and models."""

from __future__ import annotations

from .base import ResourceClient
from .cli import SystemCliResource, SystemConfigState
from .gateway import AuthResource, GatewayResource
from .service import (
    DiagnosticsResource,
    PingRequest,
    PingResource,
    PingResult,
    ServiceResource,
    compute_ping_poll_timeout,
    extract_ip_address_used,
    extract_messages,
)

__all__ = [
    "AuthResource",
    "DiagnosticsResource",
    "GatewayResource",
    "PingRequest",
    "PingResource",
    "PingResult",
    "ResourceClient",
    "ServiceResource",
    "SystemCliResource",
    "SystemConfigState",
    "compute_ping_poll_timeout",
    "extract_ip_address_used",
    "extract_messages",
]
