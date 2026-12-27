"""Gateway mock domain package (template: auth)."""

from __future__ import annotations

from typing import Any, Mapping, Optional

from .auth import AuthMockHandler


class GatewayMockDomain:
    """Routes gateway template mock endpoints to AuthMockHandler."""

    def __init__(
        self,
        *,
        username: str = "admin",
        password: str = "admin123",
    ) -> None:
        self.auth = AuthMockHandler(username=username, password=password)

    def validate_token(self, token: Optional[str]) -> bool:
        return self.auth.validate_token(token)

    def handle_login_auth(
        self,
        body: Mapping[str, Any],
        path_params: Mapping[str, str],
        token: Optional[str],
    ) -> tuple[int, dict[str, object]]:
        return self.auth.handle_login_auth(body, path_params, token)

    def handle_login(
        self,
        body: Mapping[str, Any],
        path_params: Mapping[str, str],
        token: Optional[str],
    ) -> tuple[int, dict[str, object]]:
        return self.auth.handle_login(body, path_params, token)

    def handle_logout(
        self,
        body: Mapping[str, Any],
        path_params: Mapping[str, str],
        token: Optional[str],
    ) -> tuple[int, dict[str, object]]:
        return self.auth.handle_logout(body, path_params, token)


__all__ = ["AuthMockHandler", "GatewayMockDomain"]
