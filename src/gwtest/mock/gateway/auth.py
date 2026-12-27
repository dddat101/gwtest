"""Mock handler for gateway authentication and session lifecycle endpoints."""

from __future__ import annotations

import hashlib
import secrets
import threading
from typing import Any, Mapping, Optional

from gwtest.core import derive_login_password


class AuthMockHandler:
    """Thread-safe mock state for gateway.login_auth, gateway.login, and gateway.logout."""

    def __init__(
        self,
        *,
        username: str = "admin",
        password: str = "admin123",
        user_username: str = "user",
        user_password: str = "user123",
    ) -> None:
        self.username = username
        self.password = password
        self.user_username = user_username
        self.user_password = user_password
        self._lock = threading.Lock()
        self._current_web_key: str = ""
        self._active_tokens: dict[str, str] = {}

    def validate_token(self, token: Optional[str]) -> bool:
        with self._lock:
            return bool(token) and token in self._active_tokens

    def get_token_role(self, token: Optional[str]) -> Optional[str]:
        with self._lock:
            if not token:
                return None
            return self._active_tokens.get(token)

    def handle_login_auth(
        self,
        _body: Mapping[str, Any],
        _path_params: Mapping[str, str],
        _token: Optional[str],
    ) -> tuple[int, dict[str, object]]:
        with self._lock:
            raw = secrets.token_hex(8)
            self._current_web_key = hashlib.sha512(raw.encode("ascii")).hexdigest()
            return 200, {"web_key": self._current_web_key}

    def handle_login(
        self,
        body: Mapping[str, Any],
        _path_params: Mapping[str, str],
        _token: Optional[str],
    ) -> tuple[int, dict[str, object]]:
        user = str(body.get("userName", ""))
        encoded_pwd = str(body.get("password", ""))
        with self._lock:
            if not user or not encoded_pwd or not self._current_web_key:
                return 422, {
                    "error": {
                        "code": 422,
                        "type": "login_fail",
                        "message": "Invalid credentials",
                    }
                }
            if user == self.username:
                expected_pwd = self.password
                role = "admin"
            elif self.user_username and user == self.user_username:
                expected_pwd = self.user_password
                role = "user"
            else:
                return 422, {
                    "error": {
                        "code": 422,
                        "type": "login_fail",
                        "message": "Invalid credentials",
                    }
                }
            expected = derive_login_password(expected_pwd, self._current_web_key)
            if encoded_pwd != expected:
                return 422, {
                    "error": {
                        "code": 422,
                        "type": "login_fail",
                        "message": "Invalid credentials",
                    }
                }
            token = secrets.token_hex(31)
            self._active_tokens[token] = role
            return 200, {"accessToken": token, "role": role, "expiresIn": 1200}

    def handle_logout(
        self,
        _body: Mapping[str, Any],
        _path_params: Mapping[str, str],
        token: Optional[str],
    ) -> tuple[int, dict[str, object]]:
        with self._lock:
            if token:
                self._active_tokens.pop(token, None)
        return 200, {}
