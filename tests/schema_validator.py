# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""Pure-stdlib Draft 2020-12 JSON Schema subset validator for compliance-bundle tests."""

from __future__ import annotations

import re
from typing import Any

_TYPE_CHECKERS: dict[str, Any] = {
    "object": lambda v: isinstance(v, dict),
    "array": lambda v: isinstance(v, list),
    "string": lambda v: isinstance(v, str),
    "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
    "number": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
    "boolean": lambda v: isinstance(v, bool),
    "null": lambda v: v is None,
}


def _matches_type(value: Any, expected: str | list[str]) -> bool:
    allowed = [expected] if isinstance(expected, str) else expected
    return any(_TYPE_CHECKERS[kind](value) for kind in allowed)


def _check_string(value: str, schema: dict[str, Any], path: str) -> list[str]:
    errs: list[str] = []
    if "minLength" in schema and len(value) < int(schema["minLength"]):
        errs.append(f"{path}: shorter than minLength {schema['minLength']}")
    if "pattern" in schema and not re.search(str(schema["pattern"]), value):
        errs.append(f"{path}: {value!r} fails pattern {schema['pattern']!r}")
    return errs


def _check_number(value: int | float, schema: dict[str, Any], path: str) -> list[str]:
    if "minimum" in schema and value < schema["minimum"]:
        return [f"{path}: {value} < {schema['minimum']}"]
    return []


def _check_scalar(value: Any, schema: dict[str, Any], path: str) -> list[str]:
    errs: list[str] = []
    if "const" in schema and value != schema["const"]:
        errs.append(f"{path}: expected const {schema['const']!r}, got {value!r}")
    if "enum" in schema and value not in schema["enum"]:
        errs.append(f"{path}: {value!r} not in {schema['enum']!r}")
    if isinstance(value, str):
        errs.extend(_check_string(value, schema, path))
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        errs.extend(_check_number(value, schema, path))
    return errs


def _check_object_keys(value: dict[str, Any], schema: dict[str, Any], path: str) -> list[str]:
    missing = [
        f"{path}: missing required {key!r}"
        for key in schema.get("required", ())
        if key not in value
    ]
    if schema.get("additionalProperties") is not False:
        return missing
    extras = sorted(set(value) - set(schema.get("properties", {})))
    return [*missing, f"{path}: unexpected properties {extras!r}"] if extras else missing


def _check_object(value: dict[str, Any], schema: dict[str, Any], path: str) -> list[str]:
    errs = _check_object_keys(value, schema, path)
    props: dict[str, dict[str, Any]] = schema.get("properties", {})
    add_schema = schema.get("additionalProperties")
    for key, sub_val in value.items():
        if key in props:
            errs.extend(validate_schema(sub_val, props[key], f"{path}.{key}"))
        elif isinstance(add_schema, dict):
            errs.extend(validate_schema(sub_val, add_schema, f"{path}.{key}"))
    return errs


def validate_schema(value: Any, schema: dict[str, Any], path: str = "$") -> list[str]:
    """Pure-stdlib Draft 2020-12 subset validator (zero external dependencies)."""
    expected_type = schema.get("type")
    if expected_type is not None and not _matches_type(value, expected_type):
        return [f"{path}: expected {expected_type!r}, got {type(value).__name__}"]
    errs = _check_scalar(value, schema, path)
    if isinstance(value, dict):
        errs.extend(_check_object(value, schema, path))
    elif isinstance(value, list) and isinstance(schema.get("items"), dict):
        for idx, item in enumerate(value):
            errs.extend(validate_schema(item, schema["items"], f"{path}[{idx}]"))
    return errs
