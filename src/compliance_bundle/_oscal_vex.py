# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""NIST OSCAL 1.1.3 back-matter resources, CI gate observation, and VEX risk builders."""

from __future__ import annotations

import re
from typing import Any

from compliance_bundle._models import (
    CiGateEvidence,
    CollectedEvidence,
    MutationSummaryEvidence,
    SarifBaselineEvidence,
    SarifFinding,
    VexStatement,
)
from compliance_bundle._security import deterministic_uuid, sha256_bytes
from compliance_bundle.control_catalog import DEFAULT_FRAMEWORKS, is_default_frameworks

ASSESSMENT_PLAN_HREF = "https://qa-11x.tecnoconsultores.net/assessment-plan/standard-11x/v1"

_VEX_TO_OSCAL_RISK_STATUS: dict[str, str] = {
    "affected": "open",
    "under_investigation": "investigating",
    "not_affected": "closed",
    "fixed": "closed",
}


def _make_back_matter_resource(
    uuid_val: str, title: str, description: str, rlink: dict[str, Any]
) -> dict[str, Any]:
    return {
        "uuid": uuid_val,
        "title": title,
        "description": description,
        "rlinks": [rlink],
    }


def build_back_matter(
    evidence: CollectedEvidence, root_seed: str
) -> tuple[str, dict[str, str], dict[str, Any]]:
    """Build deterministic OSCAL 1.1.3 `back-matter.resources[]` with SHA-256 hashes."""
    ap_uuid = deterministic_uuid(f"{root_seed}:resource:assessment-plan")
    ap_hash = sha256_bytes(
        f"qa-11x-assessment-plan:{evidence.repo_name}:{evidence.commit_sha}".encode()
    )
    resources: list[dict[str, Any]] = [
        _make_back_matter_resource(
            ap_uuid,
            "QA-11X Standard Assessment Plan Reference",
            "Deterministic local-first QA-11X DevSecOps assessment plan anchor.",
            {
                "href": ASSESSMENT_PLAN_HREF,
                "hashes": [{"algorithm": "SHA-256", "value": ap_hash}],
            },
        )
    ]
    resource_map: dict[str, str] = {}
    for digest in evidence.all_source_digests():
        res_uuid = deterministic_uuid(f"{root_seed}:resource:{digest.rel_path}")
        resource_map[digest.rel_path] = res_uuid
        resources.append(
            _make_back_matter_resource(
                res_uuid,
                digest.rel_path,
                f"Collected read-only QA-11X evidence artifact: {digest.rel_path}",
                {
                    "href": f"repo://{digest.rel_path}",
                    "hashes": [{"algorithm": "SHA-256", "value": digest.sha256}],
                },
            )
        )
    return f"#{ap_uuid}", resource_map, {"resources": resources}


def make_relevant_evidence(
    rel_paths: tuple[str, ...], resource_map: dict[str, str]
) -> list[dict[str, str]]:
    """Build OSCAL `relevant-evidence[]` links referencing `back-matter.resources[]`."""
    links: list[dict[str, str]] = []
    for rel_path in sorted(set(rel_paths)):
        res_uuid = resource_map.get(rel_path)
        if res_uuid is not None:
            links.append({"href": f"#{res_uuid}", "description": f"Evidence source: {rel_path}"})
    return links


def _ci_gate_coverage_props(ci_gate: CiGateEvidence) -> list[dict[str, str]]:
    if ci_gate.coverage is None:
        return []
    cov = ci_gate.coverage
    props = [
        {"name": "coverage-format", "value": cov.format},
        {"name": "coverage-line-pct", "value": f"{cov.line_pct:.2f}"},
    ]
    if cov.branch_pct is not None:
        props.append({"name": "coverage-branch-pct", "value": f"{cov.branch_pct:.2f}"})
    return props


def _ci_gate_tests_props(ci_gate: CiGateEvidence) -> list[dict[str, str]]:
    if ci_gate.tests is None:
        return []
    tst = ci_gate.tests
    return [
        {"name": "tests-total", "value": str(tst.total)},
        {"name": "tests-passed", "value": str(tst.passed)},
        {"name": "tests-failed", "value": str(tst.failed)},
        {"name": "tests-errors", "value": str(tst.errors)},
        {"name": "tests-skipped", "value": str(tst.skipped)},
    ]


def _ci_gate_wave45_props(ci_gate: CiGateEvidence) -> list[dict[str, str]]:
    props: list[dict[str, str]] = []
    if ci_gate.mutation_mode is not None:
        props.append({"name": "mutation-mode", "value": ci_gate.mutation_mode})
    if ci_gate.mutation_msi_pct is not None:
        props.append({"name": "mutation-msi-pct", "value": f"{ci_gate.mutation_msi_pct:.2f}"})
    props.extend(_ci_gate_coverage_props(ci_gate))
    props.extend(_ci_gate_tests_props(ci_gate))
    return props


def build_ci_gate_observation(
    prefix: str,
    ci_gate: CiGateEvidence,
    timestamp: str,
    resource_map: dict[str, str],
) -> dict[str, Any]:
    """Build structured OSCAL 1.1.3 observation for `.agents/artifacts/ci_gate_result.json`."""
    desc = (
        f"CI gate verdict={ci_gate.verdict} (provider={ci_gate.provider}, tier={ci_gate.tier}, "
        f"blast_plan={ci_gate.blast_plan_tier}, exit_code={ci_gate.exit_code}, "
        f"skipped={ci_gate.skipped_gates})."
    )
    obs: dict[str, Any] = {
        "uuid": deterministic_uuid(f"{prefix}:obs:CI Verification Gate"),
        "title": "CI Verification Gate (ci_gate_result.json)",
        "description": desc,
        "methods": ["EXAMINE", "TEST"],
        "collected": timestamp,
        "props": [
            {"name": "schema-version", "value": ci_gate.schema_version},
            {"name": "ci-provider", "value": ci_gate.provider},
            {"name": "qa-11x-tier", "value": ci_gate.tier},
            {"name": "ci-verdict", "value": ci_gate.verdict},
            {"name": "ci-exit-code", "value": str(ci_gate.exit_code)},
            {"name": "blast-plan-tier", "value": ci_gate.blast_plan_tier},
            {"name": "skipped-gates", "value": str(ci_gate.skipped_gates)},
            {"name": "graph-status", "value": ci_gate.graph},
            *_ci_gate_wave45_props(ci_gate),
        ],
    }
    relevant = make_relevant_evidence((ci_gate.source_file,), resource_map)
    if relevant:
        obs["relevant-evidence"] = relevant
    return obs


def _mutation_summary_props(summary: MutationSummaryEvidence) -> list[dict[str, str]]:
    props: list[dict[str, str]] = [
        {"name": "schema-version", "value": summary.schema_version},
        {"name": "mutation-mode", "value": summary.mutation_mode},
        {"name": "mutation-status", "value": summary.status},
        {"name": "mutation-min-msi-pct", "value": str(summary.min_msi_pct)},
        {"name": "mutation-scope-files", "value": str(summary.scope_files_count)},
    ]
    if summary.mutation_msi_pct is not None:
        props.append({"name": "mutation-msi-pct", "value": f"{summary.mutation_msi_pct:.2f}"})
    if summary.mutator is not None:
        props.append({"name": "mutator", "value": summary.mutator})
    return props


def build_mutation_summary_observation(
    prefix: str,
    summary: MutationSummaryEvidence,
    timestamp: str,
    resource_map: dict[str, str],
) -> dict[str, Any]:
    """Build structured OSCAL 1.1.3 observation for `.agents/.cache/mutation_summary.json`."""
    msi_label = (
        f"{summary.mutation_msi_pct:.2f}%" if summary.mutation_msi_pct is not None else "N/A"
    )
    desc = (
        f"AST mutation summary status={summary.status} (mode={summary.mutation_mode}, "
        f"msi={msi_label}, min_msi={summary.min_msi_pct}%, "
        f"scope_files={summary.scope_files_count})."
    )
    obs: dict[str, Any] = {
        "uuid": deterministic_uuid(f"{prefix}:obs:AST Mutation Summary"),
        "title": "AST Mutation Testing Summary (mutation_summary.json)",
        "description": desc,
        "methods": ["EXAMINE", "TEST"],
        "collected": timestamp,
        "props": _mutation_summary_props(summary),
    }
    relevant = make_relevant_evidence((summary.source_file,), resource_map)
    if relevant:
        obs["relevant-evidence"] = relevant
    return obs


def build_sarif_baseline_observation(
    prefix: str,
    baseline: SarifBaselineEvidence,
    timestamp: str,
    resource_map: dict[str, str],
) -> dict[str, Any]:
    """Build structured OSCAL 1.1.3 observation for `.agents/sarif-baseline.json`."""
    active_count, expired_count = baseline.status_counts_at(timestamp)
    desc = (
        f"SARIF baseline schema={baseline.schema_version} "
        f"(entries={baseline.entry_count}, active={active_count}, expired={expired_count})."
    )
    obs: dict[str, Any] = {
        "uuid": deterministic_uuid(f"{prefix}:obs:SARIF Baseline Inventory"),
        "title": "SARIF Baseline Inventory (sarif-baseline.json)",
        "description": desc,
        "methods": ["EXAMINE"],
        "collected": timestamp,
        "props": [
            {"name": "schema-version", "value": baseline.schema_version},
            {"name": "baseline-entries", "value": str(baseline.entry_count)},
            {"name": "baseline-active", "value": str(active_count)},
            {"name": "baseline-expired", "value": str(expired_count)},
        ],
    }
    relevant = make_relevant_evidence((baseline.source_file,), resource_map)
    if relevant:
        obs["relevant-evidence"] = relevant
    return obs


def _finding_matches_vuln(finding: SarifFinding, vuln_id: str) -> bool:
    if vuln_id == "UNKNOWN":
        return False
    if finding.rule_id.upper() == vuln_id:
        return True
    pattern = re.compile(rf"\b{re.escape(vuln_id)}\b", re.IGNORECASE)
    return bool(pattern.search(finding.message))


def _is_sarif_correlated(stmt: VexStatement, findings: tuple[SarifFinding, ...]) -> bool:
    return any(
        not finding.is_suppressed and _finding_matches_vuln(finding, stmt.vulnerability_id)
        for finding in findings
    )


def _format_vex_description(stmt: VexStatement, correlated: bool) -> str:
    corr_label = "correlated with active SARIF finding" if correlated else "no active SARIF match"
    detail_suffix = f" Details: {stmt.detail}" if stmt.detail else ""
    return (
        f"VEX ({stmt.source_format}) classifies {stmt.vulnerability_id} as '{stmt.status}' "
        f"({corr_label}).{detail_suffix}"
    )


def _format_vex_risk_entry(
    seed: str,
    stmt: VexStatement,
    correlated: bool,
    obs_uuid: str,
) -> dict[str, Any]:
    oscal_status = _VEX_TO_OSCAL_RISK_STATUS.get(stmt.status, "investigating")
    justification = stmt.justification or "unspecified"
    corr_flag = "true" if correlated else "false"
    statement_text = (
        f"{stmt.vulnerability_id} exploitability status is '{stmt.status}' "
        f"(justification={justification}, source={stmt.source_file})."
    )
    return {
        "uuid": deterministic_uuid(seed),
        "title": f"{stmt.vulnerability_id} ({stmt.status})",
        "description": _format_vex_description(stmt, correlated),
        "statement": statement_text,
        "status": oscal_status,
        "props": [
            {"name": "vulnerability-id", "value": stmt.vulnerability_id},
            {"name": "vex-format", "value": stmt.source_format},
            {"name": "vex-status", "value": stmt.status},
            {"name": "vex-justification", "value": justification},
            {"name": "sarif-correlated", "value": corr_flag},
            {"name": "evidence-source", "value": stmt.source_file},
        ],
        "related-observations": [{"observation-uuid": obs_uuid}],
    }


def _vex_framework_props(frameworks: tuple[str, ...]) -> list[dict[str, str]]:
    if is_default_frameworks(frameworks):
        return []
    props: list[dict[str, str]] = []
    if "iso27001" in frameworks:
        props.append({"name": "iso27001-control", "value": "ISO27001:A.8.8"})
    if "eu-cra" in frameworks:
        props.append({"name": "eu-cra-control", "value": "EU-CRA:Annex-I.2"})
        props.append({"name": "eu-cra-control", "value": "EU-CRA:Art.14"})
    return props


def build_vex_risks(
    prefix: str,
    evidence: CollectedEvidence,
    obs_uuid: str,
    frameworks: tuple[str, ...] = DEFAULT_FRAMEWORKS,
) -> list[dict[str, Any]]:
    """Build deterministic OSCAL 1.1.3 `risks[]` cross-correlating VEX statements and SARIF."""
    extra_props = _vex_framework_props(frameworks)
    risks: list[dict[str, Any]] = []
    for idx, stmt in enumerate(evidence.supply_chain.vex_statements):
        correlated = _is_sarif_correlated(stmt, evidence.sarif.findings)
        seed = f"{prefix}:risk:{idx}:{stmt.vulnerability_id}:{stmt.source_file}:{stmt.status}"
        entry = _format_vex_risk_entry(seed, stmt, correlated, obs_uuid)
        if extra_props:
            entry["props"].extend(dict(prop) for prop in extra_props)
        risks.append(entry)
    return risks
