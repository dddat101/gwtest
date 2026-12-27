"""Declarative REST endpoint registry eliminating hardcoded URLs across client and mock."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping, Optional

import yaml

from .exceptions import ConfigError, EndpointNotFoundError

_PARAM_PATTERN = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")


@dataclass(frozen=True)
class EndpointSpec:
    """Immutable specification of a single REST API endpoint."""

    name: str
    method: str
    path: str
    auth_required: bool = True
    req_schema: Optional[str] = None
    resp_schema: Optional[str] = None


class EndpointRegistry:
    """Loads endpoint definitions from YAML and resolves templated paths."""

    def __init__(
        self,
        api_prefix: str,
        specs: Mapping[str, EndpointSpec],
    ) -> None:
        clean_prefix = api_prefix.strip().rstrip("/")
        if clean_prefix and not clean_prefix.startswith("/"):
            clean_prefix = f"/{clean_prefix}"
        self._api_prefix = clean_prefix
        self._specs: dict[str, EndpointSpec] = dict(specs)
        self._matchers: list[tuple[EndpointSpec, re.Pattern[str]]] = [
            (spec, self._compile_matcher(spec)) for spec in self._specs.values()
        ]

    @property
    def api_prefix(self) -> str:
        return self._api_prefix

    def names(self) -> tuple[str, ...]:
        return tuple(self._specs.keys())

    def get(self, name: str) -> EndpointSpec:
        spec = self._specs.get(name)
        if spec is None:
            raise EndpointNotFoundError(f"Endpoint '{name}' is not registered")
        return spec

    def resolve_path(
        self,
        name: str,
        path_params: Optional[Mapping[str, object]] = None,
    ) -> str:
        """Render the full API path including prefix and any {param} placeholders."""
        spec = self.get(name)
        rendered = spec.path
        params = dict(path_params or {})
        required_keys = set(_PARAM_PATTERN.findall(rendered))
        missing = required_keys - set(params.keys())
        if missing:
            raise ConfigError(
                f"Endpoint '{name}' missing required path parameters: {', '.join(sorted(missing))}"
            )
        for key in required_keys:
            rendered = rendered.replace(f"{{{key}}}", str(params[key]))
        if not rendered.startswith("/"):
            rendered = f"/{rendered}"
        return f"{self._api_prefix}{rendered}"

    def match(self, method: str, full_path: str) -> Optional[tuple[EndpointSpec, dict[str, str]]]:
        """Match an incoming HTTP method and path to a registered EndpointSpec."""
        target_method = method.upper()
        clean_path = full_path.split("?", 1)[0]
        for spec, pattern in self._matchers:
            if spec.method != target_method:
                continue
            found = pattern.fullmatch(clean_path)
            if found is not None:
                return spec, {k: v for k, v in found.groupdict().items()}
        return None

    def path_exists_for_other_method(self, full_path: str, method: str) -> bool:
        """Return True if full_path matches a registered endpoint under a different HTTP method."""
        target_method = method.upper()
        clean_path = full_path.split("?", 1)[0]
        for spec, pattern in self._matchers:
            if spec.method != target_method and pattern.fullmatch(clean_path) is not None:
                return True
        return False

    def _compile_matcher(self, spec: EndpointSpec) -> re.Pattern[str]:
        raw_path = spec.path if spec.path.startswith("/") else f"/{spec.path}"
        full_template = f"{self._api_prefix}{raw_path}"
        escaped = re.escape(full_template)
        regex_str = re.sub(
            r"\\\{([A-Za-z_][A-Za-z0-9_]*)\\\}",
            r"(?P<\1>[^/]+)",
            escaped,
        )
        return re.compile(f"^{regex_str}$")

    @classmethod
    def from_yaml(
        cls,
        path: Path,
        *,
        api_prefix_override: Optional[str] = None,
    ) -> EndpointRegistry:
        """Load EndpointRegistry from a YAML file."""
        if not path.is_file():
            raise ConfigError(f"Endpoints file not found: {path}")
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ConfigError(f"Endpoints YAML root must be a mapping: {path}")

        prefix = (
            api_prefix_override
            if api_prefix_override is not None
            else str(raw.get("api_prefix", "/api/v1"))
        )
        raw_endpoints = raw.get("endpoints")
        if not isinstance(raw_endpoints, dict) or not raw_endpoints:
            raise ConfigError(f"Endpoints YAML must define a non-empty 'endpoints' mapping: {path}")

        specs: dict[str, EndpointSpec] = {}
        for name, entry in raw_endpoints.items():
            if not isinstance(entry, dict):
                raise ConfigError(f"Endpoint '{name}' must be a mapping in {path}")
            method = str(entry.get("method", "")).upper().strip()
            ep_path = str(entry.get("path", "")).strip()
            if not method or not ep_path:
                raise ConfigError(f"Endpoint '{name}' requires non-empty 'method' and 'path'")
            specs[str(name)] = EndpointSpec(
                name=str(name),
                method=method,
                path=ep_path,
                auth_required=bool(entry.get("auth_required", True)),
                req_schema=str(entry["req_schema"]) if entry.get("req_schema") else None,
                resp_schema=str(entry["resp_schema"]) if entry.get("resp_schema") else None,
            )
        return cls(api_prefix=prefix, specs=specs)
