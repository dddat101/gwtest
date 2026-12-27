"""Base domain resource client backed by EndpointRegistry and HttpTransport."""

from __future__ import annotations

from typing import Mapping, Optional
from urllib.parse import urlencode

from gwtest.core import (
    ApiResponse,
    AuthStrategy,
    EndpointRegistry,
    HttpTransport,
    SchemaValidator,
    StreamBody,
)


class ResourceClient:
    """Shared base class for domain-specific REST API resource clients."""

    def __init__(
        self,
        transport: HttpTransport,
        endpoints: EndpointRegistry,
        auth: AuthStrategy,
        validator: SchemaValidator,
    ) -> None:
        self._transport = transport
        self._endpoints = endpoints
        self._auth = auth
        self._validator = validator

    def call(
        self,
        endpoint_name: str,
        *,
        json_body: Optional[Mapping[str, object]] = None,
        raw_data: Optional[str | bytes] = None,
        stream_body: Optional[StreamBody] = None,
        path_params: Optional[Mapping[str, object]] = None,
        query_params: Optional[Mapping[str, object]] = None,
        headers: Optional[Mapping[str, str]] = None,
        authenticated: Optional[bool] = None,
        method_override: Optional[str] = None,
        timeout_s: Optional[float] = None,
    ) -> ApiResponse:
        """Invoke a registered endpoint by symbolic name with optional overrides."""
        spec = self._endpoints.get(endpoint_name)
        path = self._endpoints.resolve_path(endpoint_name, path_params=path_params)
        if query_params:
            encoded_qs = urlencode(
                [(str(k), str(v)) for k, v in query_params.items() if v is not None]
            )
            if encoded_qs:
                path = f"{path}?{encoded_qs}"
        use_auth = spec.auth_required if authenticated is None else authenticated
        method = method_override.upper() if method_override else spec.method

        merged_headers: dict[str, str] = {}
        if use_auth:
            merged_headers.update(self._auth.auth_headers())
        if headers:
            merged_headers.update(headers)

        return self._transport.request(
            method,
            path,
            json_body=json_body,
            raw_data=raw_data,
            stream_body=stream_body,
            headers=merged_headers,
            timeout_s=timeout_s,
        )
