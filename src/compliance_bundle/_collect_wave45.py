# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""Wave 4-5 evidence collectors: mutation_summary.json, sarif-baseline.json, and CI metrics."""

from __future__ import annotations

import datetime
import math
from pathlib import Path
from typing import Any

from compliance_bundle._models import (
    CiCoverageSummary,
    CiTestsSummary,
    MutationSummaryEvidence,
    SarifBaselineEntrySummary,
    SarifBaselineEvidence,
    as_list,
    path_present,
)
from compliance_bundle._sarif_validate import assert_no_forbidden_sarif_keys
from compliance_bundle._security import (
    ComplianceBundleError,
    is_sha256_hex,
    load_json_strict,
    parse_iso_utc,
    redact_text,
    resolve_contained_path,
    sha256_file,
)

MUTATION_SUMMARY_REL = Path(".agents/.cache/mutation_summary.json")
MUTATION_SUMMARY_SCHEMA_VERSION = "1.0"
SARIF_BASELINE_REL = Path(".agents/sarif-baseline.json")
SARIF_BASELINE_SCHEMA_VERSION = "1.0"

VALID_MUTATION_MODES: frozenset[str] = frozenset({"full", "incremental"})
VALID_MUTATION_STATUSES: frozenset[str] = frozenset({"PASSED", "FAILED", "SKIPPED", "PLANNED"})
VALID_COVERAGE_FORMATS: frozenset[str] = frozenset({"cobertura", "lcov"})
VALID_BASELINE_SEVERITIES: frozenset[str] = frozenset({"HIGH", "MEDIUM", "LOW"})


def _is_valid_pct(val: float) -> bool:
    return math.isfinite(val) and 0.0 <= val <= 100.0


def parse_pct_value(raw: Any, field: str, source: str) -> float:
    """Validate a finite percentage value in `[0.0, 100.0]`."""
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise ComplianceBundleError(f"{source} field '{field}' must be a number")
    val = float(raw)
    if not _is_valid_pct(val):
        raise ComplianceBundleError(f"{source} field '{field}' out of range [0, 100]")
    return val


def parse_optional_pct(raw: Any, field: str, source: str) -> float | None:
    """Validate an optional percentage value (`None` or finite `[0.0, 100.0]`)."""
    if raw is None:
        return None
    return parse_pct_value(raw, field, source)


def parse_non_negative_int(doc: dict[str, Any], field: str, source: str) -> int:
    """Validate a required non-negative integer field."""
    raw = doc.get(field)
    if isinstance(raw, bool) or not isinstance(raw, int) or raw < 0:
        raise ComplianceBundleError(f"{source} field '{field}' must be a non-negative integer")
    return raw


def parse_optional_mutation_mode(raw: Any, source: str) -> str | None:
    """Validate an optional mutation mode (`None`, `'full'`, or `'incremental'`)."""
    if raw is None:
        return None
    if not isinstance(raw, str) or raw not in VALID_MUTATION_MODES:
        raise ComplianceBundleError(f"{source} unsupported mutation_mode: {raw!r}")
    return raw


def _require_non_empty_str(doc: dict[str, Any], field: str, source: str) -> str:
    raw = doc.get(field)
    if not isinstance(raw, str) or not raw.strip():
        raise ComplianceBundleError(f"{source} missing non-empty '{field}'")
    return redact_text(raw.strip())


def parse_ci_coverage(raw: Any, source: str) -> CiCoverageSummary | None:
    """Validate optional `coverage` object inside `ci_gate_result.json`."""
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ComplianceBundleError(f"{source} field 'coverage' must be a JSON object")
    fmt = _require_non_empty_str(raw, "format", source)
    if fmt not in VALID_COVERAGE_FORMATS:
        raise ComplianceBundleError(f"{source} unsupported coverage format: {fmt!r}")
    return CiCoverageSummary(
        format=fmt,
        source=_require_non_empty_str(raw, "source", source),
        line_pct=parse_pct_value(raw.get("line_pct"), "coverage.line_pct", source),
        branch_pct=parse_optional_pct(raw.get("branch_pct"), "coverage.branch_pct", source),
        lines_covered=parse_non_negative_int(raw, "lines_covered", source),
        lines_valid=parse_non_negative_int(raw, "lines_valid", source),
        branches_covered=parse_non_negative_int(raw, "branches_covered", source),
        branches_valid=parse_non_negative_int(raw, "branches_valid", source),
    )


def parse_ci_tests(raw: Any, source: str) -> CiTestsSummary | None:
    """Validate optional `tests` object inside `ci_gate_result.json`."""
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ComplianceBundleError(f"{source} field 'tests' must be a JSON object")
    return CiTestsSummary(
        source=_require_non_empty_str(raw, "source", source),
        total=parse_non_negative_int(raw, "total", source),
        passed=parse_non_negative_int(raw, "passed", source),
        failed=parse_non_negative_int(raw, "failed", source),
        errors=parse_non_negative_int(raw, "errors", source),
        skipped=parse_non_negative_int(raw, "skipped", source),
    )


def _validate_mutation_summary_doc(doc: Any, source: str) -> dict[str, Any]:
    if not isinstance(doc, dict):
        raise ComplianceBundleError(f"{source} must be a JSON object")
    assert_no_forbidden_sarif_keys(doc, source)
    if doc.get("schema_version") != MUTATION_SUMMARY_SCHEMA_VERSION:
        raise ComplianceBundleError(
            f"Unsupported mutation_summary.json schema_version: {doc.get('schema_version')!r}"
        )
    if "mutation_msi_pct" not in doc:
        raise ComplianceBundleError(f"{source} missing required field 'mutation_msi_pct'")
    return doc


def _validate_mutation_status(raw_status: Any, source: str) -> str:
    status = "PLANNED" if raw_status is None else raw_status
    if not isinstance(status, str) or status not in VALID_MUTATION_STATUSES:
        raise ComplianceBundleError(f"{source} unsupported mutation status: {status!r}")
    return status


def _parse_min_msi_pct(doc: dict[str, Any], source: str) -> int:
    if "min_msi_pct" not in doc:
        return 80
    val = parse_non_negative_int(doc, "min_msi_pct", source)
    if val > 100:
        raise ComplianceBundleError(f"{source} field 'min_msi_pct' out of range [0, 100]")
    return val


def _parse_optional_mutator(raw: Any, source: str) -> str | None:
    if raw is None:
        return None
    if not isinstance(raw, str) or not raw.strip():
        raise ComplianceBundleError(f"{source} field 'mutator' must be a non-empty string or null")
    return redact_text(raw.strip())


def collect_mutation_summary(repo_root: Path) -> MutationSummaryEvidence | None:
    """Collect optional `.agents/.cache/mutation_summary.json` (schema_version `'1.0'`)."""
    if not path_present(repo_root / MUTATION_SUMMARY_REL):
        return None
    safe_file = resolve_contained_path(repo_root, MUTATION_SUMMARY_REL)
    src = MUTATION_SUMMARY_REL.as_posix()
    doc = _validate_mutation_summary_doc(load_json_strict(repo_root, MUTATION_SUMMARY_REL), src)
    mode = parse_optional_mutation_mode(doc.get("mutation_mode"), src)
    if mode is None:
        raise ComplianceBundleError(f"{src} missing required field 'mutation_mode'")
    msi_pct = parse_optional_pct(doc["mutation_msi_pct"], "mutation_msi_pct", src)
    return MutationSummaryEvidence(
        source_file=src,
        sha256=sha256_file(safe_file),
        schema_version=MUTATION_SUMMARY_SCHEMA_VERSION,
        mutation_mode=mode,
        mutation_msi_pct=msi_pct,
        min_msi_pct=_parse_min_msi_pct(doc, src),
        status=_validate_mutation_status(doc.get("status"), src),
        generated_at_utc=redact_text(str(doc.get("generated_at_utc", ""))),
        scope_files_count=len(as_list(doc.get("scope_files"))),
        mutator=_parse_optional_mutator(doc.get("mutator"), src),
    )


def _validate_baseline_root(doc: Any, source: str) -> list[Any]:
    if not isinstance(doc, dict):
        raise ComplianceBundleError(f"{source} must be a JSON object")
    assert_no_forbidden_sarif_keys(doc, source)
    if doc.get("schema_version") != SARIF_BASELINE_SCHEMA_VERSION:
        raise ComplianceBundleError(
            f"Unsupported sarif-baseline.json schema_version: {doc.get('schema_version')!r}"
        )
    entries = doc.get("entries")
    if not isinstance(entries, list):
        raise ComplianceBundleError(f"{source} field 'entries' must be a list")
    return entries


def _validate_baseline_dates(raw: dict[str, Any], label: str) -> tuple[str, str]:
    created_at = _require_non_empty_str(raw, "created_at", label)
    expires_at = _require_non_empty_str(raw, "expires_at", label)
    if parse_iso_utc(expires_at) <= parse_iso_utc(created_at):
        raise ComplianceBundleError(f"{label} expires_at must be > created_at")
    return (created_at, expires_at)


def _validate_baseline_entry(raw: Any, idx: int, source: str) -> SarifBaselineEntrySummary:
    label = f"{source} entries[{idx}]"
    if not isinstance(raw, dict):
        raise ComplianceBundleError(f"{label} must be a JSON object")
    fp = raw.get("fingerprint")
    if not is_sha256_hex(fp):
        raise ComplianceBundleError(f"{label} fingerprint must be 64-hex")
    rule_id = _require_non_empty_str(raw, "rule_id", label)
    severity = _require_non_empty_str(raw, "severity", label).upper()
    if severity not in VALID_BASELINE_SEVERITIES:
        raise ComplianceBundleError(f"{label} forbidden or invalid severity: {severity!r}")
    created_at, expires_at = _validate_baseline_dates(raw, label)
    return SarifBaselineEntrySummary(
        fingerprint=str(fp),
        rule_id=rule_id,
        severity=severity,
        created_at=created_at,
        expires_at=expires_at,
    )


def _count_expired_entries(
    entries: tuple[SarifBaselineEntrySummary, ...], reference_timestamp: str | None
) -> int:
    ref_dt = (
        parse_iso_utc(reference_timestamp)
        if reference_timestamp is not None
        else datetime.datetime.now(datetime.UTC)
    )
    return sum(1 for item in entries if ref_dt > parse_iso_utc(item.expires_at))


def collect_sarif_baseline(
    repo_root: Path,
    reference_timestamp: str | None = None,
) -> SarifBaselineEvidence | None:
    """Collect optional `.agents/sarif-baseline.json` (schema_version `'1.0'`, zero snippets)."""
    if not path_present(repo_root / SARIF_BASELINE_REL):
        return None
    safe_file = resolve_contained_path(repo_root, SARIF_BASELINE_REL)
    src = SARIF_BASELINE_REL.as_posix()
    raw_entries = _validate_baseline_root(load_json_strict(repo_root, SARIF_BASELINE_REL), src)
    entries = tuple(
        _validate_baseline_entry(item, idx, src) for idx, item in enumerate(raw_entries)
    )
    expired = _count_expired_entries(entries, reference_timestamp)
    return SarifBaselineEvidence(
        source_file=src,
        sha256=sha256_file(safe_file),
        schema_version=SARIF_BASELINE_SCHEMA_VERSION,
        entry_count=len(entries),
        active_count=len(entries) - expired,
        expired_count=expired,
        entries=entries,
    )
