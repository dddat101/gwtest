"""Dynamic JSON Schema loader and contract validator backed by schemas/*.json."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence

from jsonschema import Draft7Validator

from .exceptions import ApiSchemaError, ConfigError


class SchemaValidator:
    """Loads, caches, and validates payloads against external JSON Schema files."""

    def __init__(self, schemas_dir: Path) -> None:
        if not schemas_dir.is_dir():
            raise ConfigError(f"Schemas directory does not exist: {schemas_dir}")
        self._schemas_dir = schemas_dir.resolve()
        self._cache: dict[str, Draft7Validator] = {}

    @property
    def schemas_dir(self) -> Path:
        return self._schemas_dir

    def _get_validator(self, schema_rel_path: str) -> Draft7Validator:
        cached = self._cache.get(schema_rel_path)
        if cached is not None:
            return cached

        schema_path = (self._schemas_dir / schema_rel_path).resolve()
        if not schema_path.is_file():
            raise ConfigError(f"Schema file not found: {schema_path}")
        try:
            schema_doc: Any = json.loads(schema_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise ConfigError(f"Invalid JSON in schema {schema_path}: {exc}") from exc
        if not isinstance(schema_doc, dict):
            raise ConfigError(f"Schema root must be a JSON object: {schema_path}")

        validator = Draft7Validator(schema_doc)
        self._cache[schema_rel_path] = validator
        return validator

    def validate(
        self,
        schema_rel_path: str,
        instance: Optional[Mapping[str, object]],
        *,
        required_extra: Sequence[str] = (),
    ) -> None:
        """Validate a mapping against the given JSON Schema file."""
        validator = self._get_validator(schema_rel_path)
        if instance is None or not isinstance(instance, Mapping):
            raise ApiSchemaError(
                f"Schema validation failed ({schema_rel_path}): "
                f"expected JSON object, got {type(instance).__name__}"
            )
        payload = dict(instance)
        errors = sorted(validator.iter_errors(payload), key=lambda err: list(err.path))
        formatted: list[str] = []
        for err in errors:
            loc = ".".join(str(part) for part in err.path) or "<root>"
            formatted.append(f"{loc}: {err.message}")
        for field_name in required_extra:
            if field_name not in payload:
                formatted.append(f"{field_name}: required field is missing")
        if formatted:
            raise ApiSchemaError(
                f"Schema validation failed ({schema_rel_path}): " + "; ".join(formatted)
            )

    def validate_error_envelope(self, instance: Optional[Mapping[str, object]]) -> None:
        """Validate a standard REST error JSON envelope."""
        self.validate("common/error.json", instance)
