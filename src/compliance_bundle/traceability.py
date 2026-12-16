# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""EARS requirement-to-control traceability matrix builder with anti-CSV-injection defense."""

from __future__ import annotations

import csv
import io
import re
from dataclasses import dataclass
from typing import Any

from compliance_bundle.collectors import CalmControl, CollectedEvidence, EarsRequirement
from compliance_bundle.control_catalog import (
    DEFAULT_FRAMEWORKS,
    is_default_frameworks,
    lookup_control,
)

CSV_FORMULA_PREFIXES: tuple[str, ...] = ("=", "+", "-", "@", "\t", "\r")
BLOCKING_SEVERITIES = frozenset({"CRITICAL", "HIGH"})
CSV_HEADERS: tuple[str, ...] = (
    "REQ-NNN",
    "spec_file",
    "status",
    "linked_controls",
    "sarif_blockers",
    "commit_sha",
    "verdict",
)


@dataclass(frozen=True)
class TraceabilityRow:
    """Single row of the requirement traceability matrix."""

    req_id: str
    spec_file: str
    status: str
    linked_controls: tuple[str, ...]
    sarif_blockers: int
    commit_sha: str
    verdict: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize row to JSON-ready dictionary."""
        return {
            "req_id": self.req_id,
            "spec_file": self.spec_file,
            "status": self.status,
            "linked_controls": list(self.linked_controls),
            "sarif_blockers": self.sarif_blockers,
            "commit_sha": self.commit_sha,
            "verdict": self.verdict,
        }


def sanitize_csv_cell(value: str) -> str:
    """Neutralize spreadsheet formula injection payloads (`=`, `+`, `-`, `@`, TAB, CR)."""
    if value and value[0] in CSV_FORMULA_PREFIXES:
        return f"'{value}"
    return value


def _active_blocker_counts(evidence: CollectedEvidence) -> dict[str, int]:
    counts: dict[str, int] = {}
    for finding in evidence.sarif.findings:
        if finding.is_suppressed or finding.severity not in BLOCKING_SEVERITIES:
            continue
        key = finding.rule_id.upper()
        counts[key] = counts.get(key, 0) + 1
    return counts


def _determine_row_verdict(req: EarsRequirement, blockers: int) -> str:
    if blockers > 0:
        return "BLOCKED"
    if req.status != "APPROVED":
        return "CONDITIONAL"
    if not req.test_refs:
        return "CONDITIONAL"
    return "PASS"


def _calm_mentions_req(req_id: str, ctrl: CalmControl) -> bool:
    pattern = re.compile(rf"\b{re.escape(req_id)}\b", re.IGNORECASE)
    return bool(pattern.search(ctrl.description) or pattern.search(ctrl.name))


def _calm_matches_requirement(req: EarsRequirement, ctrl: CalmControl) -> bool:
    ctrl_id_up = ctrl.control_id.upper()
    if ctrl_id_up in {cid.upper() for cid in req.referenced_controls}:
        return True
    if _calm_mentions_req(req.req_id, ctrl):
        return True
    summary_up = req.summary.upper()
    return ctrl_id_up in summary_up or ctrl.control_key.upper() in summary_up


def _matched_calm_control_ids(
    req: EarsRequirement, calm_controls: tuple[CalmControl, ...]
) -> tuple[str, ...]:
    return tuple(
        sorted({ctrl.control_id for ctrl in calm_controls if _calm_matches_requirement(req, ctrl)})
    )


def _build_row(
    req: EarsRequirement,
    calm_controls: tuple[CalmControl, ...],
    blocker_counts: dict[str, int],
    commit_sha: str,
) -> TraceabilityRow:
    matched_calm = _matched_calm_control_ids(req, calm_controls)
    linked = tuple(sorted(set(req.referenced_controls) | set(matched_calm)))
    blockers = sum(blocker_counts.get(cid.upper(), 0) for cid in linked)
    verdict = _determine_row_verdict(req, blockers)
    return TraceabilityRow(
        req_id=req.req_id,
        spec_file=req.spec_file,
        status=req.status,
        linked_controls=linked,
        sarif_blockers=blockers,
        commit_sha=commit_sha,
        verdict=verdict,
    )


def build_traceability_rows(evidence: CollectedEvidence) -> tuple[TraceabilityRow, ...]:
    """Build deterministic traceability rows with scoped CALM control matching."""
    blocker_counts = _active_blocker_counts(evidence)
    return tuple(
        _build_row(req, evidence.calm.controls, blocker_counts, evidence.commit_sha)
        for req in evidence.specs.requirements
    )


def _row_framework_controls(
    row: TraceabilityRow, frameworks: tuple[str, ...]
) -> dict[str, list[str]]:
    mapped: dict[str, list[str]] = {}
    for fw in frameworks:
        ids = sorted(
            {
                fw_id
                for ctrl_id in row.linked_controls
                for fw_id in lookup_control(ctrl_id).ids_for_framework(fw)
            }
        )
        mapped[fw] = ids
    return mapped


def _serialize_row(row: TraceabilityRow, frameworks: tuple[str, ...]) -> dict[str, Any]:
    data = row.to_dict()
    if not is_default_frameworks(frameworks):
        data["framework_controls"] = _row_framework_controls(row, frameworks)
    return data


def build_traceability_json(
    evidence: CollectedEvidence,
    rows: tuple[TraceabilityRow, ...],
    frameworks: tuple[str, ...] = DEFAULT_FRAMEWORKS,
) -> dict[str, Any]:
    """Build JSON structure for `traceability-matrix.json`."""
    payload: dict[str, Any] = {
        "schema_version": 1,
        "repository": evidence.repo_name,
        "commit_sha": evidence.commit_sha,
        "total_requirements": len(rows),
        "rows": [_serialize_row(row, frameworks) for row in rows],
    }
    if not is_default_frameworks(frameworks):
        payload["frameworks"] = list(frameworks)
    return payload


def _csv_headers_for(frameworks: tuple[str, ...]) -> tuple[str, ...]:
    if is_default_frameworks(frameworks):
        return CSV_HEADERS
    extra = tuple(f"{fw.replace('-', '_')}_controls" for fw in frameworks)
    return (*CSV_HEADERS, *extra)


def _csv_cells_for(row: TraceabilityRow, frameworks: tuple[str, ...]) -> tuple[str, ...]:
    base = (
        row.req_id,
        row.spec_file,
        row.status,
        ";".join(row.linked_controls),
        str(row.sarif_blockers),
        row.commit_sha,
        row.verdict,
    )
    if is_default_frameworks(frameworks):
        return base
    fw_map = _row_framework_controls(row, frameworks)
    extra = tuple(";".join(fw_map[fw]) for fw in frameworks)
    return (*base, *extra)


def render_traceability_csv(
    rows: tuple[TraceabilityRow, ...],
    frameworks: tuple[str, ...] = DEFAULT_FRAMEWORKS,
) -> str:
    """Render `traceability-matrix.csv` with anti-CSV-injection neutralization."""
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(_csv_headers_for(frameworks))
    for row in rows:
        raw_cells = _csv_cells_for(row, frameworks)
        writer.writerow([sanitize_csv_cell(cell) for cell in raw_cells])
    return buffer.getvalue()
