"""Gateway authentication and session lifecycle resource client."""

from __future__ import annotations

from typing import Mapping, Optional

from gwtest.core import ApiResponse

from ..base import ResourceClient


class AuthResource(ResourceClient):
    """Client methods for /gateway/users/login* and /gateway/users/logout endpoints."""

    def get_login_auth_raw(self) -> ApiResponse:
        """Issue raw GET request to gateway.login_auth."""
        return self.call("gateway.login_auth", authenticated=False)

    def login_raw(self, payload: Mapping[str, object]) -> ApiResponse:
        """Issue raw POST request to gateway.login (useful for negative auth tests)."""
        return self.call("gateway.login", json_body=payload, authenticated=False)

    def login(
        self,
        username: Optional[str] = None,
        password: Optional[str] = None,
    ) -> str:
        """Complete challenge-response login and return the issued Access-Token."""
        return self._auth.login(username=username, password=password)

    def logout(self) -> ApiResponse:
        """Logout the current authenticated session."""
        return self._auth.logout()
