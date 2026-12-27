"""Core transport, config, endpoint registry, auth, and schema validation primitives."""

from __future__ import annotations

from .adapters import (
    CommandConfigAdapter,
    CommandExecutor,
    CommandOutput,
    ConfigAdapter,
)
from .auth import (
    DEFAULT_PBKDF2_ITERATIONS,
    DEFAULT_PBKDF2_KEY_SIZE,
    AuthStrategy,
    ChallengeResponseAuth,
    derive_login_password,
)
from .config import (
    DEFAULT_LIVE_NETNS,
    DEFAULT_TOKEN_HEADER,
    CaptureConfig,
    CapturePointConfig,
    ConnectionConfig,
    DebugConfig,
    PingTargetsConfig,
    RuntimeConfig,
    default_project_root,
    load_runtime_config,
)
from .endpoints import EndpointRegistry, EndpointSpec
from .exceptions import (
    ApiAuthError,
    ApiSchemaError,
    ApiTimeoutError,
    CaptureError,
    ConfigError,
    DebugCollectorError,
    EndpointNotFoundError,
    GwTestError,
)
from .logging_utils import SessionLogTee, TeeTextStream, strip_ansi
from .transport import (
    ApiResponse,
    HttpTraceEntry,
    HttpTraceRecorder,
    HttpTransport,
    NetnsHttpProxy,
    StreamBody,
    redact_sensitive,
)
from .validator import SchemaValidator

__all__ = [
    "ApiAuthError",
    "ApiResponse",
    "ApiSchemaError",
    "ApiTimeoutError",
    "AuthStrategy",
    "CaptureConfig",
    "CaptureError",
    "CapturePointConfig",
    "ChallengeResponseAuth",
    "CommandConfigAdapter",
    "CommandExecutor",
    "CommandOutput",
    "ConfigAdapter",
    "ConfigError",
    "ConnectionConfig",
    "DEFAULT_LIVE_NETNS",
    "DEFAULT_PBKDF2_ITERATIONS",
    "DEFAULT_PBKDF2_KEY_SIZE",
    "DEFAULT_TOKEN_HEADER",
    "DebugCollectorError",
    "DebugConfig",
    "EndpointNotFoundError",
    "EndpointRegistry",
    "EndpointSpec",
    "GwTestError",
    "HttpTraceEntry",
    "HttpTraceRecorder",
    "HttpTransport",
    "NetnsHttpProxy",
    "PingTargetsConfig",
    "RuntimeConfig",
    "SchemaValidator",
    "SessionLogTee",
    "StreamBody",
    "TeeTextStream",
    "default_project_root",
    "derive_login_password",
    "load_runtime_config",
    "redact_sensitive",
    "strip_ansi",
]
