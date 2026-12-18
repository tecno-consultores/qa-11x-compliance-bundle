# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""Unit tests for M-06 Wave 4-5 evidence propagation and all 4 FINOS CALM relation types."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from bundle_fixtures import (
    FAKE_ATTESTATION_KEY,
    FAKE_SIGNING_KEY,
    FIXED_TS,
    create_nominal_repo,
    make_ci_gate_payload,
    write_json,
)
from compliance_bundle._collect_wave45 import parse_non_negative_int, parse_pct_value
from compliance_bundle._models import CalmRelationship, SarifBaselineEvidence
from compliance_bundle._oscal_vex import (
    build_mutation_summary_observation,
    build_sarif_baseline_observation,
)
from compliance_bundle._security import (
    ComplianceBundleError,
    DuplicateJsonKeyError,
    PathContainmentError,
    parse_iso_utc,
    sha256_file,
)
from compliance_bundle.cli import BuildOptions, build_bundle
from compliance_bundle.collectors import (
    collect_all_evidence,
    collect_calm,
    collect_ci_gate,
    collect_mutation_summary,
    collect_sarif_baseline,
)
from compliance_bundle.control_catalog import parse_frameworks
from compliance_bundle.oscal_builder import build_oscal_assessment_results
from compliance_bundle.provenance import PROVENANCE_FILENAME, verify_bundle
from compliance_bundle.report import (
    ReportContext,
    compute_overall_verdict,
    render_executive_report,
)
from oscal_validator import validate_oscal_113

_FP_ACTIVE = "a" * 64
_FP_EXPIRED = "b" * 64


def _make_wave45_ci_gate() -> dict[str, Any]:
    payload = make_ci_gate_payload()
    payload["mutation_msi_pct"] = 89.25
    payload["mutation_mode"] = "incremental"
    payload["coverage"] = {
        "format": "cobertura",
        "source": "/home/alice/repo/coverage.xml",
        "line_pct": 97.5,
        "branch_pct": 95.25,
        "lines_covered": 195,
        "lines_valid": 200,
        "branches_covered": 381,
        "branches_valid": 400,
    }
    payload["tests"] = {
        "source": "/home/alice/repo/junit.xml",
        "total": 42,
        "passed": 41,
        "failed": 0,
        "errors": 0,
        "skipped": 1,
    }
    return payload


def _make_mutation_summary(
    *,
    mode: str = "incremental",
    msi_pct: float | None = 91.5,
    status: str = "PASSED",
    mutator: str | None = "ast-pytest",
) -> dict[str, Any]:
    return {
        "schema_version": "1.0",
        "generated_at_utc": FIXED_TS,
        "mutation_mode": mode,
        "mutation_msi_pct": msi_pct,
        "min_msi_pct": 80,
        "status": status,
        "escalation_reasons": [],
        "scope_files": ["src/app.py", "src/service.py"],
        "changed_production_files": ["src/app.py"],
        "direct_caller_files": ["src/service.py"],
        "direct_callers_count": 1,
        "mutator": mutator,
    }


def _make_sarif_baseline(*, include_expired: bool = False) -> dict[str, Any]:
    entries: list[dict[str, str]] = [
        {
            "fingerprint": _FP_ACTIVE,
            "rule_id": "QA-STYLE-01",
            "severity": "LOW",
            "owner": "qa-team",
            "reason": "Scheduled refactor in next sprint",
            "created_at": "2026-12-01T00:00:00Z",
            "expires_at": "2027-01-15T00:00:00Z",
        }
    ]
    if include_expired:
        entries.append(
            {
                "fingerprint": _FP_EXPIRED,
                "rule_id": "QA-CC-01",
                "severity": "MEDIUM",
                "owner": "qa-team",
                "reason": "Legacy complexity hotspot overdue",
                "created_at": "2026-10-01T00:00:00Z",
                "expires_at": "2026-12-01T00:00:00Z",
            }
        )
    return {"schema_version": "1.0", "entries": entries}


def _props_map(entry: dict[str, Any]) -> dict[str, str]:
    raw = entry.get("props")
    assert isinstance(raw, list)
    return {str(item["name"]): str(item["value"]) for item in raw if isinstance(item, dict)}


def test_calm_supports_all_four_relationship_types_and_unknown_fallback(tmp_path: Path) -> None:
    """M-06: parse connects, interacts, deployed-in, composed-of, and unknown fallback cleanly."""
    repo = tmp_path / "calm-4-types"
    write_json(
        repo / "architecture/calm.json",
        {
            "nodes": [
                {"unique-id": "operator", "node-type": "actor", "name": "Operator"},
                {"unique-id": "cluster", "node-type": "system", "name": "Cluster"},
                {"unique-id": "api-svc", "node-type": "service", "name": "API"},
                {"unique-id": "db-svc", "node-type": "database", "name": "DB"},
            ],
            "relationships": [
                {
                    "unique-id": "rel-1-connects",
                    "protocol": "TLS",
                    "relationship-type": {
                        "connects": {
                            "source": {"node": "api-svc"},
                            "destination": {"node": "db-svc"},
                        }
                    },
                },
                {
                    "unique-id": "rel-2-interacts",
                    "metadata": {"protocol": "HTTPS"},
                    "relationship-type": {
                        "interacts": {
                            "actor": " operator ",
                            "nodes": ["api-svc", " ", 123, "db-svc"],
                        }
                    },
                },
                {
                    "unique-id": "rel-3-deployed-in",
                    "relationship-type": {
                        "deployed-in": {
                            "container": "cluster",
                            "nodes": ["api-svc", "db-svc"],
                        }
                    },
                },
                {
                    "unique-id": "rel-4-composed-of",
                    "relationship-type": {
                        "composed-of": {
                            "container": "cluster",
                            "nodes": ["api-svc"],
                        }
                    },
                },
                {
                    "unique-id": "rel-5-unknown",
                    "relationship-type": {},
                },
            ],
        },
    )
    calm = collect_calm(repo)
    assert calm.relationships == (
        CalmRelationship("rel-1-connects", "api-svc", "db-svc", "TLS", "connects"),
        CalmRelationship("rel-2-interacts", "operator", "api-svc,db-svc", "HTTPS", "interacts"),
        CalmRelationship(
            "rel-3-deployed-in", "cluster", "api-svc,db-svc", "unspecified", "deployed-in"
        ),
        CalmRelationship("rel-4-composed-of", "cluster", "api-svc", "unspecified", "composed-of"),
        CalmRelationship("rel-5-unknown", "", "", "unspecified", "unknown"),
    )
    assert calm.relationships[0] == CalmRelationship("rel-1-connects", "api-svc", "db-svc", "TLS")


def test_ci_gate_wave45_fields_collected_and_redacted(tmp_path: Path) -> None:
    """M-06: collect additive mutation, coverage (cobertura/lcov), and tests fields."""
    repo = tmp_path / "ci-wave45"
    write_json(repo / ".agents/artifacts/ci_gate_result.json", _make_wave45_ci_gate())
    ci = collect_ci_gate(repo)
    assert ci is not None
    assert ci.mutation_msi_pct == 89.25
    assert ci.mutation_mode == "incremental"
    assert ci.coverage is not None
    assert ci.coverage.format == "cobertura"
    assert ci.coverage.source == "<LOCAL_HOME>/repo/coverage.xml"
    assert ci.coverage.line_pct == 97.5
    assert ci.coverage.branch_pct == 95.25
    assert (ci.coverage.lines_covered, ci.coverage.lines_valid) == (195, 200)
    assert (ci.coverage.branches_covered, ci.coverage.branches_valid) == (381, 400)
    assert ci.tests is not None
    assert ci.tests.source == "<LOCAL_HOME>/repo/junit.xml"
    counts = (ci.tests.total, ci.tests.passed, ci.tests.failed, ci.tests.errors, ci.tests.skipped)
    assert counts == (42, 41, 0, 0, 1)

    lcov_payload = make_ci_gate_payload()
    lcov_payload["mutation_msi_pct"] = None
    lcov_payload["mutation_mode"] = "full"
    lcov_payload["coverage"] = {
        "format": "lcov",
        "source": "lcov.info",
        "line_pct": 100,
        "branch_pct": None,
        "lines_covered": 10,
        "lines_valid": 10,
        "branches_covered": 0,
        "branches_valid": 0,
    }
    write_json(repo / ".agents/artifacts/ci_gate_result.json", lcov_payload)
    ci_lcov = collect_ci_gate(repo)
    assert ci_lcov is not None
    assert ci_lcov.mutation_msi_pct is None
    assert ci_lcov.mutation_mode == "full"
    assert ci_lcov.coverage is not None
    assert ci_lcov.coverage.format == "lcov"
    assert ci_lcov.coverage.branch_pct is None
    assert ci_lcov.tests is None
    with pytest.raises(ComplianceBundleError, match="out of range"):
        parse_pct_value(float("nan"), "mutation_msi_pct", "ci")
    with pytest.raises(ComplianceBundleError, match="non-negative integer"):
        parse_non_negative_int({"total": "5"}, "total", "ci")


@pytest.mark.parametrize(
    ("mutator", "match"),
    [
        ({"mutation_mode": "skipped"}, "mutation_mode"),
        ({"mutation_mode": 42}, "mutation_mode"),
        ({"mutation_msi_pct": True}, "number"),
        ({"mutation_msi_pct": "88.0"}, "number"),
        ({"mutation_msi_pct": -0.1}, "out of range"),
        ({"mutation_msi_pct": 100.5}, "out of range"),
        ({"coverage": "bad"}, "JSON object"),
        ({"coverage": {"format": "jacoco", "source": "a"}}, "coverage format"),
        ({"coverage": {"format": "lcov", "source": "   "}}, "source"),
        (
            {
                "coverage": {
                    "format": "lcov",
                    "source": "lcov.info",
                    "line_pct": 95.0,
                    "branch_pct": None,
                    "lines_covered": -1,
                    "lines_valid": 10,
                    "branches_covered": 0,
                    "branches_valid": 0,
                }
            },
            "non-negative integer",
        ),
        ({"tests": ["bad"]}, "JSON object"),
        (
            {
                "tests": {
                    "source": "junit.xml",
                    "total": True,
                    "passed": 1,
                    "failed": 0,
                    "errors": 0,
                    "skipped": 0,
                }
            },
            "non-negative integer",
        ),
        ({"snippet": "RAW_SOURCE"}, "SEC-06"),
    ],
)
def test_ci_gate_wave45_rejects_malformed_fields_fail_closed(
    tmp_path: Path, mutator: dict[str, Any], match: str
) -> None:
    """M-06: fail closed on invalid Wave 4-5 ci_gate_result.json values (incl. skipped veto)."""
    repo = tmp_path / "bad-ci-w45"
    payload = {**make_ci_gate_payload(), **mutator}
    write_json(repo / ".agents/artifacts/ci_gate_result.json", payload)
    with pytest.raises(ComplianceBundleError, match=match):
        collect_ci_gate(repo)


def test_collect_mutation_summary_valid_defaults_and_fail_closed(tmp_path: Path) -> None:
    """M-06: collect `.agents/.cache/mutation_summary.json` and fail closed on bad inputs."""
    repo = tmp_path / "mut-repo"
    assert collect_mutation_summary(repo) is None

    mut_path = repo / ".agents/.cache/mutation_summary.json"
    write_json(mut_path, _make_mutation_summary())
    ms = collect_mutation_summary(repo)
    assert ms is not None
    assert ms.source_file == ".agents/.cache/mutation_summary.json"
    assert ms.schema_version == "1.0"
    assert ms.mutation_mode == "incremental"
    assert ms.mutation_msi_pct == 91.5
    assert ms.min_msi_pct == 80
    assert ms.status == "PASSED"
    assert ms.scope_files_count == 2
    assert ms.mutator == "ast-pytest"

    # Minimal valid full summary with defaults (min_msi_pct=80, status=PLANNED, mutator=None)
    write_json(
        mut_path,
        {"schema_version": "1.0", "mutation_mode": "full", "mutation_msi_pct": None},
    )
    ms_min = collect_mutation_summary(repo)
    assert ms_min is not None
    assert ms_min.mutation_mode == "full"
    assert ms_min.mutation_msi_pct is None
    assert ms_min.min_msi_pct == 80
    assert ms_min.status == "PLANNED"
    assert ms_min.mutator is None

    # Duplicate keys and escaping symlink fail closed
    mut_path.write_text('{"schema_version": "1.0", "schema_version": "1.0"}\n', encoding="utf-8")
    with pytest.raises(DuplicateJsonKeyError, match="Duplicate JSON key"):
        collect_mutation_summary(repo)

    mut_path.unlink()
    outside = tmp_path / "outside-mut.json"
    write_json(outside, _make_mutation_summary())
    mut_path.symlink_to(outside)
    with pytest.raises(PathContainmentError, match="SEC-PATH-01"):
        collect_mutation_summary(repo)


@pytest.mark.parametrize(
    ("doc", "match"),
    [
        (["bad"], "JSON object"),
        (
            {"schema_version": "2.0", "mutation_mode": "full", "mutation_msi_pct": 85},
            "schema_version",
        ),
        ({"schema_version": "1.0", "mutation_mode": "full"}, "mutation_msi_pct"),
        ({"schema_version": "1.0", "mutation_msi_pct": 85}, "mutation_mode"),
        (
            {"schema_version": "1.0", "mutation_mode": "skipped", "mutation_msi_pct": None},
            "mutation_mode",
        ),
        (
            {
                "schema_version": "1.0",
                "mutation_mode": "full",
                "mutation_msi_pct": 85,
                "status": "BOGUS",
            },
            "mutation status",
        ),
        (
            {
                "schema_version": "1.0",
                "mutation_mode": "full",
                "mutation_msi_pct": 85,
                "min_msi_pct": 105,
            },
            "out of range",
        ),
        (
            {
                "schema_version": "1.0",
                "mutation_mode": "full",
                "mutation_msi_pct": 85,
                "mutator": "   ",
            },
            "mutator",
        ),
        (
            {
                "schema_version": "1.0",
                "mutation_mode": "full",
                "mutation_msi_pct": 85,
                "snippet": "RAW",
            },
            "SEC-06",
        ),
    ],
)
def test_collect_mutation_summary_rejects_invalid_payloads(
    tmp_path: Path, doc: Any, match: str
) -> None:
    """M-06: fail-closed validation on invalid mutation_summary.json payloads."""
    repo = tmp_path / "bad-mut"
    write_json(repo / ".agents/.cache/mutation_summary.json", doc)
    with pytest.raises(ComplianceBundleError, match=match):
        collect_mutation_summary(repo)


def test_collect_sarif_baseline_active_expired_sec_path_and_dup_keys(tmp_path: Path) -> None:
    """M-06: collect `.agents/sarif-baseline.json` metadata with SEC-PATH-01 & dup-key guards."""
    repo = tmp_path / "bl-repo"
    assert collect_sarif_baseline(repo) is None

    bl_path = repo / ".agents/sarif-baseline.json"
    write_json(bl_path, _make_sarif_baseline(include_expired=True))
    bl = collect_sarif_baseline(repo, reference_timestamp=FIXED_TS)
    assert bl is not None
    assert bl.source_file == ".agents/sarif-baseline.json"
    assert bl.schema_version == "1.0"
    assert bl.entry_count == 2
    assert (bl.active_count, bl.expired_count) == (1, 1)
    assert bl.status_counts_at(FIXED_TS) == (1, 1)
    assert bl.status_counts_at("2026-11-15T00:00:00Z") == (2, 0)
    assert bl.status_counts_at("2027-02-01T00:00:00Z") == (0, 2)

    # Live default without reference_timestamp and empty-entries fallback
    live_bl = collect_sarif_baseline(repo)
    assert live_bl is not None
    assert live_bl.entry_count == 2
    empty_fallback = SarifBaselineEvidence(".agents/sarif-baseline.json", "0" * 64, "1.0", 0, 0, 0)
    assert empty_fallback.status_counts_at(FIXED_TS) == (0, 0)
    with pytest.raises(ComplianceBundleError, match="Empty ISO-8601"):
        parse_iso_utc("   ")

    # Duplicate JSON keys rejected
    dup_bl_json = '{"schema_version": "1.0", "entries": [], "entries": []}\n'
    bl_path.write_text(dup_bl_json, encoding="utf-8")
    with pytest.raises(DuplicateJsonKeyError, match="Duplicate JSON key"):
        collect_sarif_baseline(repo)

    # Escaping symlink rejected (SEC-PATH-01)
    bl_path.unlink()
    outside = tmp_path / "outside-bl.json"
    write_json(outside, _make_sarif_baseline())
    bl_path.symlink_to(outside)
    with pytest.raises(PathContainmentError, match="SEC-PATH-01"):
        collect_sarif_baseline(repo)


@pytest.mark.parametrize(
    ("doc", "match"),
    [
        (["bad"], "JSON object"),
        ({"schema_version": "2.0", "entries": []}, "schema_version"),
        ({"schema_version": "1.0", "entries": "not-a-list"}, "must be a list"),
        ({"schema_version": "1.0", "entries": ["not-a-dict"]}, "JSON object"),
        (
            {
                "schema_version": "1.0",
                "entries": [
                    {
                        "fingerprint": "short",
                        "rule_id": "R1",
                        "severity": "LOW",
                        "created_at": "2026-12-01T00:00:00Z",
                        "expires_at": "2027-01-01T00:00:00Z",
                    }
                ],
            },
            "64-hex",
        ),
        (
            {
                "schema_version": "1.0",
                "entries": [
                    {
                        "fingerprint": _FP_ACTIVE,
                        "rule_id": "SEC-03",
                        "severity": "CRITICAL",
                        "created_at": "2026-12-01T00:00:00Z",
                        "expires_at": "2027-01-01T00:00:00Z",
                    }
                ],
            },
            "severity",
        ),
        (
            {
                "schema_version": "1.0",
                "entries": [
                    {
                        "fingerprint": _FP_ACTIVE,
                        "rule_id": "QA-01",
                        "severity": "LOW",
                        "created_at": "2026-12-10T00:00:00Z",
                        "expires_at": "2026-12-01T00:00:00Z",
                    }
                ],
            },
            "expires_at",
        ),
        (
            {
                "schema_version": "1.0",
                "entries": [],
                "snippet": "RAW_SOURCE_LEAK",
            },
            "SEC-06",
        ),
    ],
)
def test_collect_sarif_baseline_rejects_invalid_payloads(
    tmp_path: Path, doc: Any, match: str
) -> None:
    """M-06: fail-closed validation on malformed or source-leaking sarif-baseline.json."""
    repo = tmp_path / "bad-bl"
    write_json(repo / ".agents/sarif-baseline.json", doc)
    with pytest.raises(ComplianceBundleError, match=match):
        collect_sarif_baseline(repo, reference_timestamp=FIXED_TS)


def test_wave45_end_to_end_oscal_provenance_report_and_verdicts(tmp_path: Path) -> None:
    """M-06: Wave 4-5 artifacts propagate into OSCAL 1.1.3, SLSA provenance, EN/ES reports."""
    repo = create_nominal_repo(tmp_path / "w45-full")
    write_json(repo / ".agents/artifacts/ci_gate_result.json", _make_wave45_ci_gate())
    write_json(repo / ".agents/.cache/mutation_summary.json", _make_mutation_summary())
    write_json(repo / ".agents/sarif-baseline.json", _make_sarif_baseline(include_expired=False))

    out_a = tmp_path / "out-a"
    out_b = tmp_path / "out-b"
    arc_a = tmp_path / "a.tar.gz"
    arc_b = tmp_path / "b.tar.gz"
    for out_dir, arc_path in ((out_a, arc_a), (out_b, arc_b)):
        summary = build_bundle(
            BuildOptions(
                repo=repo,
                output=out_dir,
                timestamp=FIXED_TS,
                archive_path=arc_path,
                attestation_key=FAKE_ATTESTATION_KEY,
                signing_key=FAKE_SIGNING_KEY,
            )
        )
        assert summary["verdict"] == "PASS"

    assert sha256_file(arc_a) == sha256_file(arc_b)
    assert verify_bundle(arc_a, signing_key=FAKE_SIGNING_KEY, require_signature=True).valid is True

    oscal_doc = json.loads((out_a / "oscal-assessment-results.json").read_text(encoding="utf-8"))
    assert validate_oscal_113(oscal_doc) == []
    obs_list = oscal_doc["assessment-results"]["results"][0]["observations"]
    assert len(obs_list) == 7

    ci_props = _props_map(obs_list[4])
    assert ci_props["mutation-mode"] == "incremental"
    assert ci_props["mutation-msi-pct"] == "89.25"
    assert ci_props["coverage-format"] == "cobertura"
    assert ci_props["coverage-line-pct"] == "97.50"
    assert ci_props["coverage-branch-pct"] == "95.25"
    assert ci_props["tests-total"] == "42"
    assert ci_props["tests-passed"] == "41"
    assert ci_props["tests-skipped"] == "1"

    mut_obs = obs_list[5]
    assert mut_obs["title"] == "AST Mutation Testing Summary (mutation_summary.json)"
    assert _props_map(mut_obs) == {
        "schema-version": "1.0",
        "mutation-mode": "incremental",
        "mutation-status": "PASSED",
        "mutation-min-msi-pct": "80",
        "mutation-scope-files": "2",
        "mutation-msi-pct": "91.50",
        "mutator": "ast-pytest",
    }
    assert "relevant-evidence" in mut_obs

    bl_obs = obs_list[6]
    assert bl_obs["title"] == "SARIF Baseline Inventory (sarif-baseline.json)"
    assert _props_map(bl_obs) == {
        "schema-version": "1.0",
        "baseline-entries": "1",
        "baseline-active": "1",
        "baseline-expired": "0",
    }
    assert "relevant-evidence" in bl_obs

    prov_lines = (out_a / PROVENANCE_FILENAME).read_text(encoding="utf-8").splitlines()
    dep_uris = {
        d["uri"]
        for d in json.loads(prov_lines[0])["predicate"]["buildDefinition"]["resolvedDependencies"]
    }
    assert "repo://.agents/.cache/mutation_summary.json" in dep_uris
    assert "repo://.agents/sarif-baseline.json" in dep_uris

    report_en = (out_a / "EXECUTIVE_AUDIT_REPORT.md").read_text(encoding="utf-8")
    assert "line_cov=97.50%, branch_cov=95.25%" in report_en
    assert "tests=41/42" in report_en
    assert "msi=89.25%" in report_en
    assert "| AST Mutation Summary | PASSED (mode=incremental, msi=91.50%) |" in report_en
    assert "| SARIF Baseline | 1 (active=1, expired=0) |" in report_en

    out_es = tmp_path / "out-es"
    build_bundle(
        BuildOptions(
            repo=repo,
            output=out_es,
            lang="es",
            timestamp=FIXED_TS,
            attestation_key=FAKE_ATTESTATION_KEY,
            frameworks=parse_frameworks("all"),
        )
    )
    report_es = (out_es / "EXECUTIVE_AUDIT_REPORT.md").read_text(encoding="utf-8")
    assert "| Resumen de Mutación AST | PASSED (mode=incremental, msi=91.50%) |" in report_es
    assert "| Línea Base SARIF | 1 (active=1, expired=0) |" in report_es
    oscal_all = json.loads((out_es / "oscal-assessment-results.json").read_text(encoding="utf-8"))
    assert validate_oscal_113(oscal_all) == []


def test_wave45_verdict_transitions_and_optional_branch_fallbacks(tmp_path: Path) -> None:
    """M-06: cover FAILED mutation -> BLOCKED, expired baseline -> CONDITIONAL, empty rel map."""
    repo = create_nominal_repo(tmp_path / "w45-edges")
    write_json(
        repo / ".agents/.cache/mutation_summary.json",
        _make_mutation_summary(mode="full", msi_pct=None, status="SKIPPED", mutator=None),
    )
    write_json(repo / ".agents/sarif-baseline.json", _make_sarif_baseline(include_expired=True))
    lcov_ci = make_ci_gate_payload()
    lcov_ci["coverage"] = {
        "format": "lcov",
        "source": "lcov.info",
        "line_pct": 96.0,
        "branch_pct": None,
        "lines_covered": 96,
        "lines_valid": 100,
        "branches_covered": 0,
        "branches_valid": 0,
    }
    write_json(repo / ".agents/artifacts/ci_gate_result.json", lcov_ci)

    ev = collect_all_evidence(
        repo, attestation_key=FAKE_ATTESTATION_KEY, reference_timestamp=FIXED_TS
    )
    assert compute_overall_verdict(ev) == "CONDITIONAL"
    assert ev.mutation_summary is not None
    assert ev.sarif_baseline is not None
    mut_obs_no_rel = build_mutation_summary_observation("p", ev.mutation_summary, FIXED_TS, {})
    assert "relevant-evidence" not in mut_obs_no_rel
    assert "msi=N/A" in mut_obs_no_rel["description"]
    assert "mutation-msi-pct" not in _props_map(mut_obs_no_rel)
    assert "mutator" not in _props_map(mut_obs_no_rel)

    bl_obs_no_rel = build_sarif_baseline_observation("p", ev.sarif_baseline, FIXED_TS, {})
    assert "relevant-evidence" not in bl_obs_no_rel
    assert _props_map(bl_obs_no_rel)["baseline-expired"] == "1"

    oscal_doc = build_oscal_assessment_results(ev, FIXED_TS)
    assert validate_oscal_113(oscal_doc) == []
    ci_props = _props_map(oscal_doc["assessment-results"]["results"][0]["observations"][4])
    assert ci_props["coverage-line-pct"] == "96.00"
    assert "coverage-branch-pct" not in ci_props

    md = render_executive_report(ReportContext(ev, (), "CONDITIONAL", FIXED_TS, "en"))
    assert "line_cov=96.00%)" in md
    assert "branch_cov=" not in md
    assert "SKIPPED (mode=full, msi=N/A)" in md
    assert "2 (active=1, expired=1)" in md

    write_json(
        repo / ".agents/.cache/mutation_summary.json",
        _make_mutation_summary(msi_pct=60.0, status="FAILED"),
    )
    ev_failed = collect_all_evidence(
        repo, attestation_key=FAKE_ATTESTATION_KEY, reference_timestamp=FIXED_TS
    )
    assert compute_overall_verdict(ev_failed) == "BLOCKED"


def test_v100_nominal_determinism_guard_when_wave45_absent(tmp_path: Path) -> None:
    """M-06 determinism guard: absent Wave 4-5 inputs keep exact v1.0.0 observations & report."""
    repo = create_nominal_repo(tmp_path / "v100-guard")
    out_a = tmp_path / "guard-a"
    out_b = tmp_path / "guard-b"
    arc_a = tmp_path / "guard-a.tar.gz"
    arc_b = tmp_path / "guard-b.tar.gz"
    for out_dir, arc_path in ((out_a, arc_a), (out_b, arc_b)):
        build_bundle(
            BuildOptions(
                repo=repo,
                output=out_dir,
                timestamp=FIXED_TS,
                archive_path=arc_path,
                attestation_key=FAKE_ATTESTATION_KEY,
                signing_key=FAKE_SIGNING_KEY,
            )
        )
    assert sha256_file(arc_a) == sha256_file(arc_b)
    oscal = json.loads((out_a / "oscal-assessment-results.json").read_text(encoding="utf-8"))
    obs_list = oscal["assessment-results"]["results"][0]["observations"]
    assert len(obs_list) == 5
    assert set(_props_map(obs_list[4]).keys()) == {
        "schema-version",
        "ci-provider",
        "qa-11x-tier",
        "ci-verdict",
        "ci-exit-code",
        "blast-plan-tier",
        "skipped-gates",
        "graph-status",
    }
    report = (out_a / "EXECUTIVE_AUDIT_REPORT.md").read_text(encoding="utf-8")
    assert "| CI Verification Gate | PASS (provider=gitlab, tier=enterprise) |" in report
    assert "AST Mutation Summary" not in report
    assert "SARIF Baseline" not in report
