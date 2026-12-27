"""Authentication strategies for Gateway REST API sessions."""

from __future__ import annotations

import base64
import hashlib
from typing import Optional, Protocol

from .endpoints import EndpointRegistry
from .exceptions import ApiAuthError
from .transport import ApiResponse, HttpTransport
from .validator import SchemaValidator

DEFAULT_PBKDF2_ITERATIONS = 2048
DEFAULT_PBKDF2_KEY_SIZE = 32


def derive_login_password(
    password: str,
    web_key: str,
    *,
    iterations: int = DEFAULT_PBKDF2_ITERATIONS,
    key_size: int = DEFAULT_PBKDF2_KEY_SIZE,
) -> str:
    """Compute base64(PBKDF2-HMAC-SHA512-hex) credential for challenge-response login."""
    if not web_key:
        raise ApiAuthError("Login challenge salt (web_key) must not be empty")
    derived_hex = hashlib.pbkdf2_hmac(
        "sha512",
        password.encode("utf-8"),
        web_key.encode("utf-8"),
        iterations,
        dklen=key_size,
    ).hex()
    return base64.b64encode(derived_hex.encode("ascii")).decode("ascii")


class AuthStrategy(Protocol):
    """Protocol implemented by pluggable authentication handlers."""

    @property
    def access_token(self) -> Optional[str]: ...

    def set_access_token(self, token: Optional[str]) -> None: ...

    def auth_headers(self) -> dict[str, str]: ...

    def login(
        self,
        username: Optional[str] = None,
        password: Optional[str] = None,
    ) -> str: ...

    def logout(self) -> ApiResponse: ...


class ChallengeResponseAuth:
    """PBKDF2-HMAC-SHA512 challenge-response authentication using EndpointRegistry."""

    def __init__(
        self,
        transport: HttpTransport,
        endpoints: EndpointRegistry,
        validator: SchemaValidator,
    ) -> None:
        self._transport = transport
        self._endpoints = endpoints
        self._validator = validator
        self._token: Optional[str] = None

    @property
    def access_token(self) -> Optional[str]:
        return self._token

    def set_access_token(self, token: Optional[str]) -> None:
        self._token = token

    def auth_headers(self) -> dict[str, str]:
        if not self._token:
            return {}
        return {self._transport.config.token_header: self._token}

    def fetch_challenge_salt(self) -> str:
        """Fetch a fresh challenge salt via the registered gateway.login_auth endpoint."""
        spec = self._endpoints.get("gateway.login_auth")
        path = self._endpoints.resolve_path(spec.name)
        resp = self._transport.request(spec.method, path)
        if resp.status_code != 200 or resp.body is None:
            raise ApiAuthError(
                f"Login challenge failed (HTTP {resp.status_code}): {resp.raw_text[:200]}"
            )
        if spec.resp_schema:
            self._validator.validate(spec.resp_schema, resp.body)
        return str(resp.body["web_key"])

    def login(
        self,
        username: Optional[str] = None,
        password: Optional[str] = None,
    ) -> str:
        """Complete challenge-response login and store the active session token."""
        user = self._transport.config.username if username is None else username
        pwd = self._transport.config.password if password is None else password
        web_key = self.fetch_challenge_salt()
        encoded_pwd = derive_login_password(pwd, web_key)

        spec = self._endpoints.get("gateway.login")
        path = self._endpoints.resolve_path(spec.name)
        payload = {"userName": user, "password": encoded_pwd}
        if spec.req_schema:
            self._validator.validate(spec.req_schema, payload)

        resp = self._transport.request(spec.method, path, json_body=payload)
        if resp.status_code != 200 or resp.body is None:
            raise ApiAuthError(
                f"Login failed for user '{user}' (HTTP {resp.status_code}): {resp.raw_text[:200]}"
            )
        if spec.resp_schema:
            self._validator.validate(spec.resp_schema, resp.body)
        token = str(resp.body["accessToken"])
        self._token = token
        return token

    def logout(self) -> ApiResponse:
        """Invalidate the active session via gateway.logout and clear cached token."""
        spec = self._endpoints.get("gateway.logout")
        path = self._endpoints.resolve_path(spec.name)
        resp = self._transport.request(
            spec.method,
            path,
            json_body={},
            headers=self.auth_headers(),
        )
        self._token = None
        return resp
