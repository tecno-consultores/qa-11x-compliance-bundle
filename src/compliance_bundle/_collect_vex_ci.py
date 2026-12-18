# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""CycloneDX VEX, OpenVEX v0.2.0, ci_gate_result.json (1.0.0), and fleet.lock validators."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from compliance_bundle._collect_wave45 import (
    parse_ci_coverage,
    parse_ci_tests,
    parse_optional_mutation_mode,
    parse_optional_pct,
)
from compliance_bundle._models import (
    CiGateEvidence,
    OpenVexSummary,
    VexStatement,
    as_dict,
    as_list,
    first_text,
    iter_contained_glob,
    path_present,
)
from compliance_bundle._sarif_validate import assert_no_forbidden_sarif_keys
from compliance_bundle._security import (
    ComplianceBundleError,
    load_json_strict,
    redact_text,
    resolve_contained_path,
    sha256_file,
)

OPENVEX_REL = Path(".openvex.json")
SBOM_DIR_REL = Path("sbom")
CI_GATE_REL = Path(".agents/artifacts/ci_gate_result.json")
CI_GATE_SCHEMA_VERSION = "1.0.0"
FLEET_LOCK_SCHEMA_VERSION = "1.0"

_CDX_STATE_TO_VEX: dict[str, str] = {
    "not_affected": "not_affected",
    "false_positive": "not_affected",
    "resolved": "fixed",
    "resolved_with_pedigree": "fixed",
    "exploitable": "affected",
    "in_triage": "under_investigation",
}


def _extract_cdx_products(vuln: dict[str, Any]) -> tuple[str, ...]:
    refs = [
        redact_text(str(item.get("ref", "")).strip())
        for item in as_list(vuln.get("affects"))
        if isinstance(item, dict) and item.get("ref")
    ]
    return tuple(sorted(set(refs)))


def _parse_cdx_vuln(vuln: dict[str, Any], rel_posix: str) -> VexStatement:
    vuln_id = redact_text(str(vuln.get("id", "UNKNOWN")).strip().upper() or "UNKNOWN")
    analysis = as_dict(vuln.get("analysis"))
    raw_state = str(analysis.get("state", "unknown")).strip().lower()
    status = _CDX_STATE_TO_VEX.get(raw_state, "unknown")
    justification = redact_text(str(analysis.get("justification", "")).strip())
    detail = redact_text(first_text(analysis.get("detail"), vuln.get("description")))
    return VexStatement(
        vulnerability_id=vuln_id,
        status=status,
        justification=justification,
        detail=detail[:240],
        source_format="cyclonedx-vex",
        source_file=rel_posix,
        products=_extract_cdx_products(vuln),
    )


def extract_cyclonedx_vex(doc: dict[str, Any], rel_posix: str) -> list[VexStatement]:
    """Extract normalized VEX statements from CycloneDX `vulnerabilities[]`."""
    raw_vulns = doc.get("vulnerabilities")
    if raw_vulns is None:
        return []
    if not isinstance(raw_vulns, list):
        raise ComplianceBundleError(f"CycloneDX vulnerabilities must be a list: {rel_posix}")
    return [_parse_cdx_vuln(item, rel_posix) for item in raw_vulns if isinstance(item, dict)]


def _extract_openvex_vuln_id(stmt: dict[str, Any]) -> str:
    raw_vuln = stmt.get("vulnerability")
    if isinstance(raw_vuln, dict):
        raw_id = first_text(raw_vuln.get("name"), raw_vuln.get("@id"), "UNKNOWN")
    else:
        raw_id = str(raw_vuln or "UNKNOWN")
    return redact_text(raw_id.strip().upper() or "UNKNOWN")


def _extract_openvex_products(stmt: dict[str, Any]) -> tuple[str, ...]:
    products: list[str] = []
    for entry in as_list(stmt.get("products")):
        val = entry.get("@id", "") if isinstance(entry, dict) else str(entry or "")
        if val:
            products.append(redact_text(str(val).strip()))
    return tuple(sorted(set(products)))


def _parse_openvex_statement(stmt: dict[str, Any], rel_posix: str) -> VexStatement:
    status = str(stmt.get("status", "unknown")).strip().lower() or "unknown"
    detail = first_text(stmt.get("impact_statement"), stmt.get("action_statement"))
    return VexStatement(
        vulnerability_id=_extract_openvex_vuln_id(stmt),
        status=status,
        justification=redact_text(str(stmt.get("justification", "")).strip()),
        detail=redact_text(detail)[:240],
        source_format="openvex-0.2.0",
        source_file=rel_posix,
        products=_extract_openvex_products(stmt),
    )


def _summarize_openvex_doc(repo_root: Path, rel_posix: str, safe_file: Path) -> OpenVexSummary:
    doc = load_json_strict(repo_root, rel_posix)
    if not isinstance(doc, dict):
        raise ComplianceBundleError(f"OpenVEX document must be a JSON object: {rel_posix}")
    raw_stmts = doc.get("statements", [])
    if not isinstance(raw_stmts, list):
        raise ComplianceBundleError(f"OpenVEX statements must be a list: {rel_posix}")
    parsed: list[VexStatement] = []
    counts: dict[str, int] = {}
    for item in raw_stmts:
        if isinstance(item, dict):
            stmt = _parse_openvex_statement(item, rel_posix)
            parsed.append(stmt)
            counts[stmt.status] = counts.get(stmt.status, 0) + 1
    return OpenVexSummary(
        source_file=rel_posix,
        sha256=sha256_file(safe_file),
        statement_count=len(raw_stmts),
        status_counts=tuple(sorted(counts.items())),
        statements=tuple(parsed),
    )


def _discover_openvex_files(repo_root: Path) -> list[tuple[str, Path]]:
    root_real = repo_root.resolve()
    discovered: dict[str, Path] = {}
    if path_present(repo_root / OPENVEX_REL):
        safe = resolve_contained_path(repo_root, OPENVEX_REL)
        discovered[safe.relative_to(root_real).as_posix()] = safe
    for safe_file in iter_contained_glob(repo_root, SBOM_DIR_REL, "*.openvex.json"):
        discovered.setdefault(safe_file.relative_to(root_real).as_posix(), safe_file)
    return [(key, discovered[key]) for key in sorted(discovered)]


def collect_openvex_docs(
    repo_root: Path,
) -> tuple[tuple[OpenVexSummary, ...], tuple[VexStatement, ...]]:
    """Collect OpenVEX v0.2.0 documents from `.openvex.json` and `sbom/*.openvex.json`."""
    summaries: list[OpenVexSummary] = []
    statements: list[VexStatement] = []
    for rel_posix, safe_file in _discover_openvex_files(repo_root):
        summary = _summarize_openvex_doc(repo_root, rel_posix, safe_file)
        summaries.append(summary)
        statements.extend(summary.statements)
    return tuple(summaries), tuple(statements)


def _require_int_field(doc: dict[str, Any], field: str, source: str) -> int:
    raw = doc.get(field, 0)
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise ComplianceBundleError(f"{source} field '{field}' must be an integer")
    return raw


def _validate_ci_gate_doc(doc: Any, source: str) -> dict[str, Any]:
    if not isinstance(doc, dict):
        raise ComplianceBundleError("ci_gate_result.json must be a JSON object")
    assert_no_forbidden_sarif_keys(doc, source)
    if doc.get("schema_version") != CI_GATE_SCHEMA_VERSION:
        raise ComplianceBundleError(
            f"Unsupported ci_gate_result.json schema_version: {doc.get('schema_version')!r}"
        )
    if not isinstance(doc.get("verdict"), str) or not doc["verdict"].strip():
        raise ComplianceBundleError("ci_gate_result.json missing non-empty 'verdict'")
    return doc


def collect_ci_gate(repo_root: Path) -> CiGateEvidence | None:
    """Collect optional `.agents/artifacts/ci_gate_result.json` (schema_version 1.0.0)."""
    if not path_present(repo_root / CI_GATE_REL):
        return None
    safe_file = resolve_contained_path(repo_root, CI_GATE_REL)
    src = CI_GATE_REL.as_posix()
    doc = _validate_ci_gate_doc(load_json_strict(repo_root, CI_GATE_REL), src)
    return CiGateEvidence(
        source_file=src,
        sha256=sha256_file(safe_file),
        schema_version=CI_GATE_SCHEMA_VERSION,
        provider=redact_text(str(doc.get("provider", "local"))),
        tier=redact_text(str(doc.get("tier", "standard"))),
        lang=redact_text(str(doc.get("lang", "en"))),
        blast_plan_tier=redact_text(str(doc.get("blast_plan_tier", "unknown"))),
        estimated_savings_pct=_require_int_field(doc, "estimated_savings_pct", src),
        graph=redact_text(str(doc.get("graph", "SKIPPED"))),
        skipped_gates=_require_int_field(doc, "skipped_gates", src),
        sarif_path=redact_text(str(doc.get("sarif_path", ""))),
        verdict_sha=redact_text(str(doc.get("verdict_sha", ""))),
        exports=redact_text(str(doc.get("exports", ""))),
        verdict=redact_text(str(doc["verdict"]).strip().upper()),
        exit_code=_require_int_field(doc, "exit_code", src),
        mutation_msi_pct=parse_optional_pct(doc.get("mutation_msi_pct"), "mutation_msi_pct", src),
        mutation_mode=parse_optional_mutation_mode(doc.get("mutation_mode"), src),
        coverage=parse_ci_coverage(doc.get("coverage"), src),
        tests=parse_ci_tests(doc.get("tests"), src),
    )


def validate_fleet_lock_doc(doc: Any, rel_path: Path) -> dict[str, Any]:
    """Validate `fleet.lock.json` JSON object and frozen `schema_version: '1.0'`."""
    if not isinstance(doc, dict):
        raise ComplianceBundleError(f"fleet.lock.json must be a JSON object: {rel_path}")
    raw_ver = doc.get("schema_version")
    if raw_ver != FLEET_LOCK_SCHEMA_VERSION:
        raise ComplianceBundleError(
            f"Unsupported fleet.lock.json schema_version in {rel_path}: {raw_ver!r}"
        )
    return doc
