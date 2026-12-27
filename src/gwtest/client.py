"""Top-level GatewayClient facade composing transport, auth, registry, and template resources."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from gwtest.core import (
    AuthStrategy,
    ChallengeResponseAuth,
    ConnectionConfig,
    EndpointRegistry,
    HttpTraceRecorder,
    HttpTransport,
    RuntimeConfig,
    SchemaValidator,
)
from gwtest.resources import GatewayResource, ServiceResource


class GatewayClient:
    """Thin facade exposing domain resources (client.gateway, client.service, ...)."""

    def __init__(
        self,
        connection: ConnectionConfig,
        endpoints: EndpointRegistry,
        validator: SchemaValidator,
        *,
        trace_recorder: Optional[HttpTraceRecorder] = None,
        auth_strategy: Optional[AuthStrategy] = None,
        ssl_keylog_file: Optional[Path] = None,
    ) -> None:
        self._transport = HttpTransport(
            connection,
            trace_recorder=trace_recorder,
            ssl_keylog_file=ssl_keylog_file,
        )
        self._endpoints = endpoints
        self._validator = validator
        self._auth: AuthStrategy = auth_strategy or ChallengeResponseAuth(
            self._transport,
            self._endpoints,
            self._validator,
        )
        self.gateway = GatewayResource(self._transport, self._endpoints, self._auth, self._validator)
        self.service = ServiceResource(self._transport, self._endpoints, self._auth, self._validator)

    @classmethod
    def from_runtime_config(
        cls,
        runtime: RuntimeConfig,
        *,
        connection_override: Optional[ConnectionConfig] = None,
        trace_recorder: Optional[HttpTraceRecorder] = None,
        ssl_keylog_file: Optional[Path] = None,
    ) -> GatewayClient:
        """Instantiate GatewayClient from a resolved RuntimeConfig."""
        conn = connection_override or runtime.connection
        endpoints = EndpointRegistry.from_yaml(
            runtime.endpoints_file,
            api_prefix_override=conn.api_prefix,
        )
        validator = SchemaValidator(runtime.schemas_dir)
        recorder = trace_recorder or HttpTraceRecorder(max_entries=runtime.debug.trace_buffer_size)
        return cls(
            conn,
            endpoints,
            validator,
            trace_recorder=recorder,
            ssl_keylog_file=ssl_keylog_file,
        )

    @property
    def config(self) -> ConnectionConfig:
        return self._transport.config

    @property
    def endpoints(self) -> EndpointRegistry:
        return self._endpoints

    @property
    def validator(self) -> SchemaValidator:
        return self._validator

    @property
    def trace(self) -> HttpTraceRecorder:
        return self._transport.trace

    @property
    def access_token(self) -> Optional[str]:
        return self._auth.access_token

    def set_access_token(self, token: Optional[str]) -> None:
        self._auth.set_access_token(token)

    def close(self) -> None:
        self._transport.close()

    def __enter__(self) -> GatewayClient:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()
