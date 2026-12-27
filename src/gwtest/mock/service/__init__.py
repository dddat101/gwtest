"""Service mock domain package (template: diagnostics.ping)."""

from __future__ import annotations

from typing import Any, Mapping, Optional

from gwtest.core import PingTargetsConfig, SchemaValidator

from .diagnostics import PingMockHandler


class ServiceMockDomain:
    """Routes service template mock endpoints to PingMockHandler."""

    def __init__(self, validator: SchemaValidator, targets: PingTargetsConfig) -> None:
        self.ping = PingMockHandler(validator, targets)

    def handle_diagnostics_ping(
        self,
        body: Mapping[str, Any],
        path_params: Mapping[str, str],
        token: Optional[str],
    ) -> tuple[int, dict[str, object]]:
        return self.ping.handle_diagnostics_ping(body, path_params, token)

    def handle_diagnostics_ping_stop(
        self,
        body: Mapping[str, Any],
        path_params: Mapping[str, str],
        token: Optional[str],
    ) -> tuple[int, dict[str, object]]:
        return self.ping.handle_diagnostics_ping_stop(body, path_params, token)


__all__ = ["PingMockHandler", "ServiceMockDomain"]
