# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""Read-only QA-11X evidence collectors with SEC-PATH-01 containment and SEC-06 redaction."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

from compliance_bundle._collect_calm_supply import collect_calm, collect_supply_chain
from compliance_bundle._collect_sarif_specs import collect_sarif, collect_specs
from compliance_bundle._collect_vex_ci import collect_ci_gate
from compliance_bundle._collect_wave45 import collect_mutation_summary, collect_sarif_baseline
from compliance_bundle._models import (
    AttestationEvidence,
    CalmControl,
    CalmEvidence,
    CalmNode,
    CalmRelationship,
    CiCoverageSummary,
    CiGateEvidence,
    CiTestsSummary,
    CollectedEvidence,
    EarsRequirement,
    FleetLockSummary,
    MutationSummaryEvidence,
    OpenVexSummary,
    SarifBaselineEntrySummary,
    SarifBaselineEvidence,
    SarifEvidence,
    SarifFinding,
    SarifSuppression,
    SbomSummary,
    SourceDigest,
    SpecEvidence,
    SupplyChainEvidence,
    VexStatement,
    as_dict,
    as_list,
    first_text,
    path_present,
)
from compliance_bundle._security import (
    AttestationError,
    ComplianceBundleError,
    canonical_json_bytes,
    constant_time_equals,
    hmac_sha256_hex,
    is_sha256_hex,
    load_json_strict,
    redact_text,
    resolve_contained_path,
    sha256_bytes,
    sha256_file,
)

ATTESTATION_KEY_ENV = "QA11X_ATTESTATION_KEY"
ATTESTATION_REL = Path(".agents/artifacts/pr_verdict_attestation.json")
_SHA40_RE = re.compile(r"^[0-9a-fA-F]{7,40}$")

__all__ = [
    "ATTESTATION_KEY_ENV",
    "ATTESTATION_REL",
    "AttestationEvidence",
    "CalmControl",
    "CalmEvidence",
    "CalmNode",
    "CalmRelationship",
    "CiCoverageSummary",
    "CiGateEvidence",
    "CiTestsSummary",
    "CollectedEvidence",
    "EarsRequirement",
    "FleetLockSummary",
    "MutationSummaryEvidence",
    "OpenVexSummary",
    "SarifBaselineEntrySummary",
    "SarifBaselineEvidence",
    "SarifEvidence",
    "SarifFinding",
    "SarifSuppression",
    "SbomSummary",
    "SourceDigest",
    "SpecEvidence",
    "SupplyChainEvidence",
    "VexStatement",
    "collect_all_evidence",
    "collect_attestation",
    "collect_calm",
    "collect_ci_gate",
    "collect_mutation_summary",
    "collect_sarif",
    "collect_sarif_baseline",
    "collect_specs",
    "collect_supply_chain",
]


def _verify_keyed_attestation_hmac(
    canonical_bytes: bytes, declared_hmac: Any, attestation_key: str
) -> str:
    if not isinstance(declared_hmac, str) or not declared_hmac:
        raise AttestationError("Attestation missing hmac_sha256 while key is configured")
    expected = hmac_sha256_hex(attestation_key, canonical_bytes)
    if not constant_time_equals(expected, declared_hmac):
        raise AttestationError("Attestation HMAC-SHA256 verification failed")
    return "verified"


def _verify_attestation_hmac(
    canonical_bytes: bytes, declared_hmac: Any, attestation_key: str | None
) -> str:
    if attestation_key:
        return _verify_keyed_attestation_hmac(canonical_bytes, declared_hmac, attestation_key)
    has_hmac = isinstance(declared_hmac, str) and bool(declared_hmac)
    return "present_unverified" if has_hmac else "unsigned"


def _to_optional_float(value: Any) -> float | None:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    return None


def _validate_attestation_schema_and_manifest(doc: dict[str, Any]) -> str | None:
    raw_ver = doc.get("schema_version")
    if isinstance(raw_ver, bool) or raw_ver != 1:
        raise AttestationError(f"Unsupported pr_verdict_attestation schema_version: {raw_ver!r}")
    raw_manifest = doc.get("manifest_sha256")
    if raw_manifest is None:
        return None
    if not is_sha256_hex(raw_manifest):
        raise AttestationError("Attestation manifest_sha256 must be 64-hex lowercase or null (R1)")
    return str(raw_manifest)


def _build_attestation_evidence(
    doc: dict[str, Any], file_sha: str, hmac_status: str, manifest_sha: str | None
) -> AttestationEvidence:
    gate = as_dict(doc.get("release_gate"))
    diff_cov = as_dict(doc.get("diff_coverage"))
    breaker = as_dict(doc.get("breaker_health"))
    reasons = tuple(redact_text(str(item)) for item in as_list(doc.get("blocking_reasons")))
    return AttestationEvidence(
        source_file=ATTESTATION_REL.as_posix(),
        source_sha256=file_sha,
        schema_version=1,
        generated_at_utc=str(doc.get("generated_at_utc", "")),
        git_head_sha=str(doc.get("git_head_sha", "UNKNOWN")),
        git_tree_sha=str(doc.get("git_tree_sha", "")),
        worktree_clean=bool(doc.get("worktree_clean", False)),
        verdict=str(doc.get("verdict", "UNKNOWN")),
        risk_level=str(doc.get("risk_level", "UNKNOWN")),
        release_gate_decision=str(gate.get("decision", "UNKNOWN")),
        diff_line_coverage_pct=_to_optional_float(diff_cov.get("line_coverage_pct")),
        diff_branch_coverage_pct=_to_optional_float(diff_cov.get("branch_coverage_pct")),
        breaker_blocked=bool(breaker.get("blocked", False)),
        blocking_reasons=reasons,
        sha256_verified=True,
        hmac_status=hmac_status,
        manifest_sha256=manifest_sha,
    )


def _validate_attestation_sha256(doc: dict[str, Any]) -> bytes:
    declared_sha = doc.get("attestation_sha256")
    core = {k: v for k, v in doc.items() if k not in {"attestation_sha256", "hmac_sha256"}}
    canonical = canonical_json_bytes(core)
    computed_sha = sha256_bytes(canonical)
    if not isinstance(declared_sha, str) or not constant_time_equals(computed_sha, declared_sha):
        raise AttestationError("pr_verdict_attestation.json SHA-256 digest mismatch")
    return canonical


def collect_attestation(
    repo_root: Path, attestation_key: str | None = None
) -> AttestationEvidence | None:
    """Collect and cryptographically verify `pr_verdict_attestation.json` (R1)."""
    if not path_present(repo_root / ATTESTATION_REL):
        return None
    doc = load_json_strict(repo_root, ATTESTATION_REL)
    if not isinstance(doc, dict):
        raise AttestationError("pr_verdict_attestation.json root must be a JSON object")
    manifest_sha = _validate_attestation_schema_and_manifest(doc)
    canonical = _validate_attestation_sha256(doc)
    hmac_status = _verify_attestation_hmac(canonical, doc.get("hmac_sha256"), attestation_key)
    safe_path = resolve_contained_path(repo_root, ATTESTATION_REL)
    return _build_attestation_evidence(doc, sha256_file(safe_path), hmac_status, manifest_sha)


def _resolve_git_ref(repo_root: Path, ref_value: str) -> str:
    ref_rel = Path(".git") / ref_value
    if not path_present(repo_root / ref_rel):
        return "UNKNOWN"
    safe_ref = resolve_contained_path(repo_root, ref_rel)
    return safe_ref.read_text(encoding="utf-8").strip() if safe_ref.is_file() else "UNKNOWN"


def _read_git_head_sha(repo_root: Path) -> str:
    head_rel = Path(".git/HEAD")
    if not path_present(repo_root / head_rel):
        return "UNKNOWN"
    safe_head = resolve_contained_path(repo_root, head_rel)
    if not safe_head.is_file():
        return "UNKNOWN"
    raw = safe_head.read_text(encoding="utf-8").strip()
    candidate = _resolve_git_ref(repo_root, raw[5:].strip()) if raw.startswith("ref: ") else raw
    return candidate if _SHA40_RE.match(candidate) else "UNKNOWN"


def _resolve_commit_sha(resolved_root: Path, attestation: AttestationEvidence | None) -> str:
    if attestation is not None and attestation.git_head_sha != "UNKNOWN":
        return attestation.git_head_sha
    return _read_git_head_sha(resolved_root)


def collect_all_evidence(
    repo_root: Path,
    attestation_key: str | None = None,
    repo_name: str | None = None,
    reference_timestamp: str | None = None,
) -> CollectedEvidence:
    """Collect all QA-11X evidence artifacts read-only from `repo_root`."""
    resolved_root = repo_root.resolve()
    if not resolved_root.is_dir():
        raise ComplianceBundleError(f"Repository path is not a directory: {repo_root}")
    key = attestation_key if attestation_key is not None else os.environ.get(ATTESTATION_KEY_ENV)
    attestation = collect_attestation(resolved_root, attestation_key=key or None)
    resolved_name = first_text((repo_name or "").strip(), resolved_root.name)
    return CollectedEvidence(
        repo_name=resolved_name,
        commit_sha=_resolve_commit_sha(resolved_root, attestation),
        attestation=attestation,
        sarif=collect_sarif(resolved_root),
        specs=collect_specs(resolved_root),
        calm=collect_calm(resolved_root),
        supply_chain=collect_supply_chain(resolved_root),
        ci_gate=collect_ci_gate(resolved_root),
        mutation_summary=collect_mutation_summary(resolved_root),
        sarif_baseline=collect_sarif_baseline(
            resolved_root, reference_timestamp=reference_timestamp
        ),
    )
