# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""Unified R6 4-level SARIF v2.1.0 severity resolver, SEC-06 source guard, and URI validator."""

from __future__ import annotations

import math
import re
from typing import Any
from urllib.parse import unquote

from compliance_bundle._models import as_dict
from compliance_bundle._security import ComplianceBundleError, PathContainmentError, redact_text

FORBIDDEN_SARIF_SOURCE_KEYS: frozenset[str] = frozenset(
    {"snippet", "contextRegion", "contents", "rendered"}
)
_VALID_R6_SEVERITIES: frozenset[str] = frozenset({"CRITICAL", "HIGH", "MEDIUM", "LOW"})
_LEVEL_TO_SEVERITY: dict[str, str] = {
    "error": "HIGH",
    "warning": "MEDIUM",
    "note": "LOW",
    "none": "LOW",
}
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")


def _scan_dict_for_source_keys(mapping: dict[str, Any], source_rel: str) -> None:
    for key, value in mapping.items():
        if key in FORBIDDEN_SARIF_SOURCE_KEYS:
            raise ComplianceBundleError(
                f"[SEC-06] Forbidden SARIF source-code field '{key}' in {source_rel}"
            )
        assert_no_forbidden_sarif_keys(value, source_rel)


def assert_no_forbidden_sarif_keys(node: Any, source_rel: str) -> None:
    """Reject SARIF payloads carrying embedded source-code fields fail-closed (SEC-06)."""
    if isinstance(node, dict):
        _scan_dict_for_source_keys(node, source_rel)
    elif isinstance(node, list):
        for item in node:
            assert_no_forbidden_sarif_keys(item, source_rel)


def _strip_relative_file_scheme(decoded: str, source_rel: str) -> str:
    if decoded.startswith("file:///"):
        raise PathContainmentError(
            f"[SEC-PATH-01] Absolute SARIF file URI rejected in {source_rel}: {decoded}"
        )
    return decoded[7:] if decoded.startswith("file://") else decoded


def _assert_safe_uri_syntax(cleaned: str, source_rel: str) -> None:
    if "\x00" in cleaned:
        raise PathContainmentError(f"[SEC-PATH-01] NUL byte in SARIF URI ({source_rel})")
    if "\\" in cleaned or cleaned.startswith("/"):
        raise PathContainmentError(
            f"[SEC-PATH-01] Unsafe absolute or backslash SARIF URI in {source_rel}: {cleaned}"
        )
    if _WINDOWS_DRIVE_RE.match(cleaned):
        raise PathContainmentError(
            f"[SEC-PATH-01] Drive-qualified SARIF URI rejected in {source_rel}: {cleaned}"
        )


def _clean_relative_parts(cleaned: str, raw_uri: str, source_rel: str) -> str:
    raw_parts = cleaned.split("/")
    if ".." in raw_parts:
        raise PathContainmentError(
            f"[SEC-PATH-01] Path traversal rejected in SARIF URI ({source_rel}): {raw_uri}"
        )
    parts = [part for part in raw_parts if part not in ("", ".")]
    return redact_text("/".join(parts)) if parts else "."


def validate_sarif_uri(raw_uri: str, source_rel: str) -> str:
    """Validate and normalize a relative SARIF artifact URI under SEC-PATH-01."""
    decoded = unquote(raw_uri.strip())
    if not decoded or decoded == ".":
        return "."
    cleaned = _strip_relative_file_scheme(decoded, source_rel)
    _assert_safe_uri_syntax(cleaned, source_rel)
    return _clean_relative_parts(cleaned, raw_uri, source_rel)


def _severity_from_label(raw: Any) -> str | None:
    label = str(raw or "").strip().upper()
    if label == "INFO":
        return "LOW"
    return label if label in _VALID_R6_SEVERITIES else None


def _score_to_severity(score: float) -> str:
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"


def _severity_from_cvss(raw: Any) -> str | None:
    if raw is None or isinstance(raw, bool):
        return None
    try:
        score = float(raw)
    except TypeError, ValueError:
        return None
    return _score_to_severity(score) if math.isfinite(score) else None


def _severity_from_properties(props: dict[str, Any]) -> str | None:
    explicit = _severity_from_label(props.get("severity"))
    if explicit is not None:
        return explicit
    return _severity_from_cvss(props.get("security-severity"))


def _resolve_level_fallback(result: dict[str, Any], rule: dict[str, Any]) -> str:
    res_level = str(result.get("level") or "").strip().lower()
    if res_level in _LEVEL_TO_SEVERITY:
        return _LEVEL_TO_SEVERITY[res_level]
    default_cfg = as_dict(rule.get("defaultConfiguration"))
    rule_level = str(default_cfg.get("level") or "").strip().lower()
    return _LEVEL_TO_SEVERITY.get(rule_level, "LOW")


def resolve_sarif_severity_r6(result: dict[str, Any], rule: dict[str, Any]) -> str:
    """Resolve SARIF severity using canonical R6 4-level precedence (INFO -> LOW)."""
    from_result = _severity_from_properties(as_dict(result.get("properties")))
    if from_result is not None:
        return from_result
    from_rule = _severity_from_properties(as_dict(rule.get("properties")))
    if from_rule is not None:
        return from_rule
    return _resolve_level_fallback(result, rule)
