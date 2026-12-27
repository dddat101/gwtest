"""Gateway domain resource package (template: auth)."""

from __future__ import annotations

from typing import Mapping, Optional

from gwtest.core import ApiResponse, AuthStrategy, EndpointRegistry, HttpTransport, SchemaValidator

from ..base import ResourceClient
from .auth import AuthResource


class GatewayResource(ResourceClient):
    """Aggregate gateway resource exposing client.gateway.auth and convenience aliases."""

    def __init__(
        self,
        transport: HttpTransport,
        endpoints: EndpointRegistry,
        auth: AuthStrategy,
        validator: SchemaValidator,
    ) -> None:
        super().__init__(transport, endpoints, auth, validator)
        self.auth = AuthResource(transport, endpoints, auth, validator)

    def get_login_auth_raw(self) -> ApiResponse:
        return self.auth.get_login_auth_raw()

    def login_raw(self, payload: Mapping[str, object]) -> ApiResponse:
        return self.auth.login_raw(payload)

    def login(self, username: Optional[str] = None, password: Optional[str] = None) -> str:
        return self.auth.login(username=username, password=password)

    def logout(self) -> ApiResponse:
        return self.auth.logout()


__all__ = ["AuthResource", "GatewayResource"]
