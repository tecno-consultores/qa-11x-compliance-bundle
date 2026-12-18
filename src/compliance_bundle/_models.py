# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""Immutable evidence data models and shared containment helpers for collectors."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from compliance_bundle._security import parse_iso_utc, resolve_contained_path


@dataclass(frozen=True)
class SourceDigest:
    """Reference to an input evidence artifact and its SHA-256 digest."""

    rel_path: str
    sha256: str


@dataclass(frozen=True)
class AttestationEvidence:
    """Verified snapshot of `.agents/artifacts/pr_verdict_attestation.json`."""

    source_file: str
    source_sha256: str
    schema_version: int
    generated_at_utc: str
    git_head_sha: str
    git_tree_sha: str
    worktree_clean: bool
    verdict: str
    risk_level: str
    release_gate_decision: str
    diff_line_coverage_pct: float | None
    diff_branch_coverage_pct: float | None
    breaker_blocked: bool
    blocking_reasons: tuple[str, ...]
    sha256_verified: bool
    hmac_status: str
    manifest_sha256: str | None = None


@dataclass(frozen=True)
class CiCoverageSummary:
    """Optional Wave 4-5 coverage metrics from `ci_gate_result.json`."""

    format: str
    source: str
    line_pct: float
    branch_pct: float | None
    lines_covered: int
    lines_valid: int
    branches_covered: int
    branches_valid: int


@dataclass(frozen=True)
class CiTestsSummary:
    """Optional Wave 4-5 test totals from `ci_gate_result.json`."""

    source: str
    total: int
    passed: int
    failed: int
    errors: int
    skipped: int


@dataclass(frozen=True)
class CiGateEvidence:
    """Read-only snapshot of `.agents/artifacts/ci_gate_result.json` (`1.0.0`)."""

    source_file: str
    sha256: str
    schema_version: str
    provider: str
    tier: str
    lang: str
    blast_plan_tier: str
    estimated_savings_pct: int
    graph: str
    skipped_gates: int
    sarif_path: str
    verdict_sha: str
    exports: str
    verdict: str
    exit_code: int
    mutation_msi_pct: float | None = None
    mutation_mode: str | None = None
    coverage: CiCoverageSummary | None = None
    tests: CiTestsSummary | None = None


@dataclass(frozen=True)
class MutationSummaryEvidence:
    """Read-only snapshot of optional `.agents/.cache/mutation_summary.json` (`1.0`)."""

    source_file: str
    sha256: str
    schema_version: str
    mutation_mode: str
    mutation_msi_pct: float | None
    min_msi_pct: int
    status: str
    generated_at_utc: str
    scope_files_count: int
    mutator: str | None = None


@dataclass(frozen=True)
class SarifBaselineEntrySummary:
    """Metadata-only summary of one `.agents/sarif-baseline.json` entry (zero source code)."""

    fingerprint: str
    rule_id: str
    severity: str
    created_at: str
    expires_at: str


@dataclass(frozen=True)
class SarifBaselineEvidence:
    """Read-only snapshot of optional `.agents/sarif-baseline.json` (`1.0`)."""

    source_file: str
    sha256: str
    schema_version: str
    entry_count: int
    active_count: int
    expired_count: int
    entries: tuple[SarifBaselineEntrySummary, ...] = ()

    def status_counts_at(self, reference_timestamp: str) -> tuple[int, int]:
        """Return deterministic `(active_count, expired_count)` at `reference_timestamp`."""
        if not self.entries:
            return (self.active_count, self.expired_count)
        ref_dt = parse_iso_utc(reference_timestamp)
        expired = sum(1 for item in self.entries if ref_dt > parse_iso_utc(item.expires_at))
        return (len(self.entries) - expired, expired)


@dataclass(frozen=True)
class SarifSuppression:
    """Redacted SARIF v2.1.0 suppression entry."""

    kind: str
    status: str
    justification: str


@dataclass(frozen=True)
class SarifFinding:
    """Redacted SARIF v2.1.0 finding (zero source code embedded)."""

    rule_id: str
    severity: str
    message: str
    artifact_uri: str
    start_line: int | None
    source_file: str
    suppressions: tuple[SarifSuppression, ...]
    fingerprint: str | None = None

    @property
    def is_suppressed(self) -> bool:
        """Return True when at least one non-rejected suppression covers this finding."""
        return any(item.status != "rejected" for item in self.suppressions)


@dataclass(frozen=True)
class SarifEvidence:
    """Aggregated SARIF v2.1.0 findings and suppressions."""

    source_files: tuple[SourceDigest, ...]
    findings: tuple[SarifFinding, ...]


@dataclass(frozen=True)
class EarsRequirement:
    """Single EARS requirement extracted from `docs/specs/features/*.spec.md`."""

    req_id: str
    spec_file: str
    status: str
    priority: str
    summary: str
    test_refs: tuple[str, ...]
    referenced_controls: tuple[str, ...]


@dataclass(frozen=True)
class SpecEvidence:
    """Aggregated EARS specification inventory."""

    source_files: tuple[SourceDigest, ...]
    requirements: tuple[EarsRequirement, ...]


@dataclass(frozen=True)
class CalmNode:
    """FINOS CALM architecture node."""

    unique_id: str
    node_type: str
    name: str


@dataclass(frozen=True)
class CalmRelationship:
    """FINOS CALM architecture relationship."""

    unique_id: str
    source: str
    destination: str
    protocol: str
    relationship_type: str = "connects"


@dataclass(frozen=True)
class CalmControl:
    """FINOS CALM architectural control."""

    control_key: str
    control_id: str
    name: str
    description: str
    nodes: tuple[str, ...]
    relationships: tuple[str, ...]


@dataclass(frozen=True)
class CalmEvidence:
    """Aggregated FINOS CALM architecture topology and controls."""

    source_files: tuple[SourceDigest, ...]
    nodes: tuple[CalmNode, ...]
    relationships: tuple[CalmRelationship, ...]
    controls: tuple[CalmControl, ...]


@dataclass(frozen=True)
class VexStatement:
    """Normalized CycloneDX VEX or OpenVEX v0.2.0 exploitability statement."""

    vulnerability_id: str
    status: str
    justification: str
    detail: str
    source_format: str
    source_file: str
    products: tuple[str, ...] = ()


@dataclass(frozen=True)
class SbomSummary:
    """CycloneDX SBOM metadata summary."""

    source_file: str
    sha256: str
    bom_format: str
    spec_version: str
    component_count: int


@dataclass(frozen=True)
class OpenVexSummary:
    """OpenVEX exploitability summary."""

    source_file: str
    sha256: str
    statement_count: int
    status_counts: tuple[tuple[str, int], ...]
    statements: tuple[VexStatement, ...] = ()


@dataclass(frozen=True)
class FleetLockSummary:
    """Optional `fleet.lock.json` image digest lockfile summary."""

    source_file: str
    sha256: str
    schema_version: str
    manifest_sha256: str
    certified_at: str | None
    total_images: int
    certified_images: int


@dataclass(frozen=True)
class SupplyChainEvidence:
    """Aggregated CycloneDX SBOM, VEX/OpenVEX, and optional fleet.lock evidence."""

    sboms: tuple[SbomSummary, ...]
    openvex: OpenVexSummary | None
    fleet_lock: FleetLockSummary | None
    openvex_docs: tuple[OpenVexSummary, ...] = ()
    vex_statements: tuple[VexStatement, ...] = ()

    def _effective_openvex_docs(self) -> tuple[OpenVexSummary, ...]:
        if self.openvex_docs:
            return self.openvex_docs
        return (self.openvex,) if self.openvex is not None else ()

    def source_digests(self) -> list[SourceDigest]:
        """Return all supply-chain input digests."""
        digests = [SourceDigest(item.source_file, item.sha256) for item in self.sboms]
        digests.extend(
            SourceDigest(item.source_file, item.sha256) for item in self._effective_openvex_docs()
        )
        if self.fleet_lock is not None:
            digests.append(SourceDigest(self.fleet_lock.source_file, self.fleet_lock.sha256))
        return digests


@dataclass(frozen=True)
class CollectedEvidence:
    """Complete read-only evidence snapshot collected from a QA-11X repository."""

    repo_name: str
    commit_sha: str
    attestation: AttestationEvidence | None
    sarif: SarifEvidence
    specs: SpecEvidence
    calm: CalmEvidence
    supply_chain: SupplyChainEvidence
    ci_gate: CiGateEvidence | None = None
    mutation_summary: MutationSummaryEvidence | None = None
    sarif_baseline: SarifBaselineEvidence | None = None

    def all_source_digests(self) -> tuple[SourceDigest, ...]:
        """Return deduplicated input evidence digests sorted by relative path."""
        return _collect_all_source_digests(self)


def _optional_artifact_digests(evidence: CollectedEvidence) -> list[SourceDigest]:
    digests: list[SourceDigest] = []
    if evidence.attestation is not None:
        digests.append(
            SourceDigest(evidence.attestation.source_file, evidence.attestation.source_sha256)
        )
    for item in (evidence.ci_gate, evidence.mutation_summary, evidence.sarif_baseline):
        if item is not None:
            digests.append(SourceDigest(item.source_file, item.sha256))
    return digests


def _collect_all_source_digests(evidence: CollectedEvidence) -> tuple[SourceDigest, ...]:
    raw = _optional_artifact_digests(evidence)
    raw.extend(evidence.sarif.source_files)
    raw.extend(evidence.specs.source_files)
    raw.extend(evidence.calm.source_files)
    raw.extend(evidence.supply_chain.source_digests())
    deduped = {item.rel_path: item for item in raw}
    return tuple(deduped[key] for key in sorted(deduped))


def as_dict(value: Any) -> dict[str, Any]:
    """Return value if it is a dict, otherwise an empty dict."""
    return value if isinstance(value, dict) else {}


def as_list(value: Any) -> list[Any]:
    """Return value if it is a list, otherwise an empty list."""
    return value if isinstance(value, list) else []


def path_present(path: Path) -> bool:
    """Return True when path exists or is a symlink (including dangling symlinks)."""
    return path.exists() or path.is_symlink()


def first_text(*candidates: Any) -> str:
    """Return stringified first truthy candidate, or empty string."""
    for item in candidates:
        if item:
            return str(item)
    return ""


def iter_contained_glob(repo_root: Path, rel_dir: Path, pattern: str) -> list[Path]:
    """Return sorted contained files matching `pattern` under `repo_root / rel_dir`."""
    candidate_dir = repo_root / rel_dir
    if not path_present(candidate_dir):
        return []
    safe_dir = resolve_contained_path(repo_root, rel_dir)
    if not safe_dir.is_dir():
        return []
    matches = sorted(candidate_dir.glob(pattern), key=lambda item: item.name)
    return [resolve_contained_path(repo_root, item) for item in matches]
