# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""Unit tests for `oscal_builder.py`, `traceability.py`, and `report.py`."""

from __future__ import annotations

from pathlib import Path

from bundle_fixtures import (
    FAKE_ATTESTATION_KEY,
    FIXED_TS,
    create_nominal_repo,
    create_virgin_repo,
    make_attestation_payload,
    write_json,
)
from compliance_bundle.collectors import collect_all_evidence
from compliance_bundle.oscal_builder import OSCAL_VERSION, build_oscal_assessment_results
from compliance_bundle.report import (
    ReportContext,
    compute_overall_verdict,
    render_executive_report,
)
from compliance_bundle.traceability import (
    TraceabilityRow,
    build_traceability_json,
    build_traceability_rows,
    render_traceability_csv,
    sanitize_csv_cell,
)


def test_oscal_assessment_results_schema_and_determinism(tmp_path: Path) -> None:
    repo = create_nominal_repo(tmp_path / "nominal")
    ev = collect_all_evidence(repo, attestation_key=FAKE_ATTESTATION_KEY)
    doc_a = build_oscal_assessment_results(ev, FIXED_TS)
    doc_b = build_oscal_assessment_results(ev, FIXED_TS)
    assert doc_a == doc_b

    ar = doc_a["assessment-results"]
    assert ar["metadata"]["oscal-version"] == OSCAL_VERSION
    assert ar["metadata"]["last-modified"] == FIXED_TS
    result = ar["results"][0]
    reviewed = {
        item["control-id"]
        for item in result["reviewed-controls"]["control-selections"][0]["include-controls"]
    }
    assert {"QA-RULE-ZERO", "QA-GIT-GATE-01", "QA-PG17-RLS", "SEC-14"}.issubset(reviewed)
    assert len(result["observations"]) == 4
    states = {item["target"]["status"]["state"] for item in result["findings"]}
    assert states == {"satisfied"}


def test_csv_injection_neutralization_on_all_dangerous_prefixes() -> None:
    payloads = [
        "=cmd|'/C calc'!A0",
        "+2+3+cmd|' /C calc'!A0",
        "-2+3",
        "@SUM(1+1)",
        "\t=1+1",
        "\r=1+1",
    ]
    for raw in payloads:
        safe = sanitize_csv_cell(raw)
        assert safe == f"'{raw}"
    assert sanitize_csv_cell("REQ-001") == "REQ-001"
    assert sanitize_csv_cell("") == ""

    row = TraceabilityRow(
        req_id="REQ-001",
        spec_file="=cmd|'/C calc'!A0",
        status="APPROVED",
        linked_controls=("+SEC-01",),
        sarif_blockers=0,
        commit_sha="@deadbeef",
        verdict="PASS",
    )
    rendered = render_traceability_csv((row,))
    assert "'=cmd|'/C calc'!A0" in rendered
    assert "'+SEC-01" in rendered
    assert "'@deadbeef" in rendered


def test_verdict_and_reports_cover_pass_conditional_and_blocked(tmp_path: Path) -> None:
    nominal = create_nominal_repo(tmp_path / "pass-repo")
    ev_pass = collect_all_evidence(nominal, attestation_key=FAKE_ATTESTATION_KEY)
    assert compute_overall_verdict(ev_pass) == "PASS"
    rows_pass = build_traceability_rows(ev_pass)
    assert all(row.verdict == "PASS" for row in rows_pass)
    trace_json = build_traceability_json(ev_pass, rows_pass)
    assert trace_json["total_requirements"] == 2

    md_en = render_executive_report(ReportContext(ev_pass, rows_pass, "PASS", FIXED_TS, "en"))
    md_es = render_executive_report(ReportContext(ev_pass, rows_pass, "PASS", FIXED_TS, "es"))
    assert "QA-11X Executive Audit Report" in md_en
    assert "Informe Ejecutivo de Auditoría QA-11X" in md_es

    virgin = create_virgin_repo(tmp_path / "virgin-repo")
    ev_virgin = collect_all_evidence(virgin)
    assert compute_overall_verdict(ev_virgin) == "CONDITIONAL"
    md_virgin = render_executive_report(ReportContext(ev_virgin, (), "CONDITIONAL", FIXED_TS, "en"))
    assert "Not present" in md_virgin


def test_blocked_verdict_from_sarif_and_attestation_and_conditional_supply_chain(
    tmp_path: Path,
) -> None:
    blocked_repo = create_nominal_repo(tmp_path / "blocked")
    write_json(
        blocked_repo / ".agents/artifacts/pr_verdict_attestation.json",
        make_attestation_payload(verdict="BLOQUEADO", decision="NO_GO", breaker_blocked=True),
    )
    write_json(
        blocked_repo / ".agents/.cache/sarif/high.sarif",
        {
            "version": "2.1.0",
            "runs": [
                {
                    "results": [
                        {
                            "ruleId": "SEC-14",
                            "level": "error",
                            "message": {"text": "Missing WORM lock"},
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": "src/worm.py"},
                                        "region": {"startLine": 9},
                                    }
                                }
                            ],
                        }
                    ]
                }
            ],
        },
    )
    ev_blocked = collect_all_evidence(blocked_repo, attestation_key=FAKE_ATTESTATION_KEY)
    assert compute_overall_verdict(ev_blocked) == "BLOCKED"
    rows = build_traceability_rows(ev_blocked)
    assert rows[0].verdict == "BLOCKED"
    assert rows[0].sarif_blockers == 1
    oscal = build_oscal_assessment_results(ev_blocked, FIXED_TS)
    oscal_findings = oscal["assessment-results"]["results"][0]["findings"]
    states = [item["target"]["status"]["state"] for item in oscal_findings]
    assert "not-satisfied" in states
    md = render_executive_report(ReportContext(ev_blocked, rows, "BLOCKED", FIXED_TS, "en"))
    assert "APSC-DV-001350" in md

    cond_repo = create_nominal_repo(tmp_path / "cond-vex")
    write_json(cond_repo / ".openvex.json", {"statements": [{"status": "affected"}]})
    ev_vex = collect_all_evidence(cond_repo, FAKE_ATTESTATION_KEY)
    assert compute_overall_verdict(ev_vex) == "CONDITIONAL"

    cond_fleet = create_nominal_repo(tmp_path / "cond-fleet")
    write_json(
        cond_fleet / "fleet.lock.json",
        {"schema_version": "1.0", "images": [{"id": "a", "certified": False}]},
    )
    ev_fleet = collect_all_evidence(cond_fleet, FAKE_ATTESTATION_KEY)
    assert compute_overall_verdict(ev_fleet) == "CONDITIONAL"

    cond_draft = create_nominal_repo(tmp_path / "cond-draft")
    (cond_draft / "docs/specs/features/draft.spec.md").write_text(
        "- **Status:** DRAFT\n- **REQ-099** `[MUST]`: THE SYSTEM SHALL log events.\n",
        encoding="utf-8",
    )
    ev_draft = collect_all_evidence(cond_draft, FAKE_ATTESTATION_KEY)
    assert compute_overall_verdict(ev_draft) == "CONDITIONAL"
    draft_rows = [r for r in build_traceability_rows(ev_draft) if r.req_id == "REQ-099"]
    assert draft_rows[0].verdict == "CONDITIONAL"
