# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""Immutable evidence data models and shared containment helpers for collectors."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from compliance_bundle._security import resolve_contained_path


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
    """Aggregated CycloneDX SBOM, OpenVEX, and optional fleet.lock evidence."""

    sboms: tuple[SbomSummary, ...]
    openvex: OpenVexSummary | None
    fleet_lock: FleetLockSummary | None

    def source_digests(self) -> list[SourceDigest]:
        """Return all supply-chain input digests."""
        digests = [SourceDigest(item.source_file, item.sha256) for item in self.sboms]
        if self.openvex is not None:
            digests.append(SourceDigest(self.openvex.source_file, self.openvex.sha256))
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

    def all_source_digests(self) -> tuple[SourceDigest, ...]:
        """Return deduplicated input evidence digests sorted by relative path."""
        raw: list[SourceDigest] = []
        if self.attestation is not None:
            raw.append(SourceDigest(self.attestation.source_file, self.attestation.source_sha256))
        raw.extend(self.sarif.source_files)
        raw.extend(self.specs.source_files)
        raw.extend(self.calm.source_files)
        raw.extend(self.supply_chain.source_digests())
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
