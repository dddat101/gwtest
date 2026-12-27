"""Domain exceptions for the gwtest gateway validation framework."""

from __future__ import annotations


class GwTestError(RuntimeError):
    """Base exception for all gwtest framework errors."""


class ConfigError(GwTestError):
    """Raised when profile YAML, CLI arguments, or environment configuration is invalid."""


class EndpointNotFoundError(GwTestError):
    """Raised when an endpoint name is missing from the declarative endpoint registry."""


class ApiAuthError(GwTestError):
    """Raised when login challenge, token issuance, or logout fails."""


class ApiSchemaError(GwTestError):
    """Raised when an HTTP request or response violates its JSON Schema contract."""


class ApiTimeoutError(GwTestError):
    """Raised when an asynchronous operation exceeds its polling deadline."""


class DebugCollectorError(GwTestError):
    """Raised when a DUT debug collector encounters an unrecoverable configuration error."""


class CaptureError(GwTestError):
    """Raised when per-testcase PCAP packet capture fails to start or configure."""
