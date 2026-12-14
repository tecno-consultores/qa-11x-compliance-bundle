# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""Unit tests for `oscal_builder.py`, `traceability.py`, `report.py`, and OSCAL 1.1.3 validator."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from bundle_fixtures import (
    FAKE_ATTESTATION_KEY,
    FIXED_TS,
    create_nominal_repo,
    create_virgin_repo,
    make_attestation_payload,
    make_ci_gate_payload,
    write_json,
)
from compliance_bundle import __version__
from compliance_bundle.collectors import (
    CalmControl,
    CalmEvidence,
    CollectedEvidence,
    EarsRequirement,
    SarifEvidence,
    SpecEvidence,
    SupplyChainEvidence,
    collect_all_evidence,
)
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
from oscal_validator import validate_oscal_113


def _props_map(entry: dict[str, Any]) -> dict[str, str]:
    raw = entry.get("props")
    assert isinstance(raw, list)
    return {str(item["name"]): str(item["value"]) for item in raw if isinstance(item, dict)}


def test_req_002_oscal_113_back_matter_ci_obs_vex_risks_and_validator(tmp_path: Path) -> None:
    # REQ-002: OSCAL 1.1.3 back-matter.resources[], CI gate obs, VEX risks[], offline validator
    repo = create_nominal_repo(tmp_path / "nominal")
    ev = collect_all_evidence(repo, attestation_key=FAKE_ATTESTATION_KEY)
    doc_a = build_oscal_assessment_results(ev, FIXED_TS)
    doc_b = build_oscal_assessment_results(ev, FIXED_TS)
    assert doc_a == doc_b
    assert validate_oscal_113(doc_a) == []

    ar = doc_a["assessment-results"]
    meta = ar["metadata"]
    assert meta["title"] == "QA-11X Compliance Assessment Results — nominal"
    assert meta["version"] == __version__
    assert meta["oscal-version"] == "1.1.3"
    assert meta["oscal-version"] == OSCAL_VERSION
    assert meta["last-modified"] == FIXED_TS
    assert meta["props"] == [
        {"name": "qa-11x-bundle-version", "value": __version__},
        {"name": "repository", "value": "nominal"},
        {"name": "commit-sha", "value": ev.commit_sha},
    ]
    resources = ar["back-matter"]["resources"]
    assert resources[0]["title"] == "QA-11X Standard Assessment Plan Reference"
    assert resources[0]["rlinks"][0]["hashes"][0]["algorithm"] == "SHA-256"
    assert ar["import-ap"]["href"] == f"#{resources[0]['uuid']}"
    by_title = {item["title"]: item for item in resources}
    ci_res = by_title[".agents/artifacts/ci_gate_result.json"]
    assert ci_res["rlinks"][0]["href"] == "repo://.agents/artifacts/ci_gate_result.json"

    result = ar["results"][0]
    assert result["title"] == "QA-11X Automated DevSecOps Assessment"
    assert result["start"] == FIXED_TS
    assert result["end"] == FIXED_TS
    assert len(result["observations"]) == 5
    ci_obs = result["observations"][4]
    assert ci_obs["title"] == "CI Verification Gate (ci_gate_result.json)"
    assert ci_obs["relevant-evidence"] == [
        {
            "href": f"#{ci_res['uuid']}",
            "description": "Evidence source: .agents/artifacts/ci_gate_result.json",
        }
    ]
    assert _props_map(ci_obs) == {
        "schema-version": "1.0.0",
        "ci-provider": "gitlab",
        "qa-11x-tier": "enterprise",
        "ci-verdict": "PASS",
        "ci-exit-code": "0",
        "blast-plan-tier": "pr-targeted",
        "skipped-gates": "0",
        "graph-status": "PASS",
    }


def test_req_002_oscal_113_observations_and_finding_props_exact(tmp_path: Path) -> None:
    # REQ-002: exact OSCAL 1.1.3 observation titles/methods/descriptions and STIG/ASVS finding props
    repo = create_nominal_repo(tmp_path / "nominal-props")
    ev = collect_all_evidence(repo, attestation_key=FAKE_ATTESTATION_KEY)
    result = build_oscal_assessment_results(ev, FIXED_TS)["assessment-results"]["results"][0]

    assert [obs["title"] for obs in result["observations"]] == [
        "PR Verdict Attestation",
        "SARIF v2.1.0 Static Security Scan",
        "EARS Specs & FINOS CALM Architecture",
        "Supply Chain (CycloneDX SBOM, VEX/OpenVEX, Fleet Lock)",
        "CI Verification Gate (ci_gate_result.json)",
    ]
    assert result["observations"][0]["methods"] == ["EXAMINE", "TEST"]
    assert result["observations"][0]["collected"] == FIXED_TS
    assert "Verified SHA-256 attestation" in result["observations"][0]["description"]
    assert "SBOMs=1, VEX statements=2" in result["observations"][3]["description"]
    assert len(result["risks"]) == 2
    assert result["risks"][0]["status"] == "closed"
    assert result["risks"][1]["status"] == "closed"

    att_finding = result["findings"][0]
    sarif_finding = result["findings"][1]
    calm_finding = result["findings"][2]
    assert att_finding["target"]["target-id"] == "QA-GIT-GATE-01"
    assert att_finding["target"]["status"]["state"] == "satisfied"
    assert sarif_finding["target"] == {
        "type": "objective-id",
        "target-id": "SEC-14",
        "status": {"state": "satisfied"},
    }
    assert _props_map(sarif_finding) == {
        "qa-11x-rule-id": "SEC-14",
        "severity": "LOW",
        "stig-v6r5": "APSC-DV-001350,APSC-DV-000650",
        "owasp-asvs-5.0": "ASVS-5.0-V16.4.1",
        "evidence-source": ".agents/artifacts/qa11x.sarif",
        "suppressed": "true",
    }
    assert calm_finding["target"]["target-id"] == "QA-PG17-RLS"
    assert calm_finding["target"]["status"]["state"] == "satisfied"


def test_req_002_oscal_113_vex_sarif_correlation_and_negative_validator(tmp_path: Path) -> None:
    # REQ-002: cross-correlate affected VEX against active SARIF and validate negative OSCAL cases
    repo = create_nominal_repo(tmp_path / "vex-corr")
    write_json(
        repo / ".agents/.cache/sarif/cve.sarif",
        {
            "version": "2.1.0",
            "runs": [
                {
                    "results": [
                        {
                            "ruleId": "CVE-2026-7777",
                            "level": "error",
                            "message": {"text": "Active CVE-2026-7777 exposure"},
                        }
                    ]
                }
            ],
        },
    )
    write_json(
        repo / "sbom/vuln.openvex.json",
        {
            "@context": "https://openvex.dev/ns/v0.2.0",
            "statements": [
                {
                    "vulnerability": {"name": "CVE-2026-7777"},
                    "status": "affected",
                    "action_statement": "Upgrade dependency",
                }
            ],
        },
    )
    ev = collect_all_evidence(repo, attestation_key=FAKE_ATTESTATION_KEY)
    doc = build_oscal_assessment_results(ev, FIXED_TS)
    assert validate_oscal_113(doc) == []
    risks = doc["assessment-results"]["results"][0]["risks"]
    cve_risk = next(r for r in risks if "CVE-2026-7777" in r["title"])
    assert cve_risk["status"] == "open"
    props = {p["name"]: p["value"] for p in cve_risk["props"]}
    assert props["sarif-correlated"] == "true"

    # Virgin repo omits empty findings & risks while remaining valid OSCAL 1.1.3
    virgin_ev = collect_all_evidence(create_virgin_repo(tmp_path / "virgin-oscal"))
    virgin_doc = build_oscal_assessment_results(virgin_ev, FIXED_TS)
    assert validate_oscal_113(virgin_doc) == []
    virgin_res = virgin_doc["assessment-results"]["results"][0]
    assert "risks" not in virgin_res
    assert "findings" not in virgin_res
    assert virgin_res["observations"][0]["description"] == (
        "No pr_verdict_attestation.json found in workspace."
    )
    assert virgin_res["observations"][3]["description"] == (
        "SBOMs=0, VEX statements=0, fleet.lock=not present."
    )

    # Negative structural checks on offline OSCAL validator
    broken = build_oscal_assessment_results(ev, FIXED_TS)
    broken["assessment-results"]["metadata"]["oscal-version"] = "1.1.2"
    broken["assessment-results"]["import-ap"]["href"] = "#00000000-0000-4000-8000-000000000000"
    broken["assessment-results"]["results"][0]["risks"][0]["status"] = "invalid-status"
    err_text = "\n".join(validate_oscal_113(broken))
    assert "1.1.3" in err_text
    assert "import-ap.href" in err_text
    assert "invalid status" in err_text


def test_req_003_scoped_calm_traceability_and_csv_injection(tmp_path: Path) -> None:
    # REQ-003: CALM controls only link to matched requirements, never Cartesian-bound to all REQs
    repo = create_nominal_repo(tmp_path / "scoped-trace")
    ev = collect_all_evidence(repo, attestation_key=FAKE_ATTESTATION_KEY)
    row_tuple = build_traceability_rows(ev)
    rows = {row.req_id: row for row in row_tuple}
    assert rows["REQ-001"].linked_controls == ("QA-PG17-RLS", "SEC-14")
    assert rows["REQ-002"].linked_controls == ("QA-GIT-GATE-01", "SEC-CI-ACTION-REF")
    assert "QA-PG17-RLS" not in rows["REQ-002"].linked_controls
    trace_doc = build_traceability_json(ev, row_tuple)
    assert trace_doc["schema_version"] == 1
    assert trace_doc["repository"] == "scoped-trace"
    assert trace_doc["commit_sha"] == ev.commit_sha
    assert trace_doc["total_requirements"] == 2
    assert trace_doc["rows"][0] == {
        "req_id": "REQ-001",
        "spec_file": "docs/specs/features/compliance.spec.md",
        "status": "APPROVED",
        "linked_controls": ["QA-PG17-RLS", "SEC-14"],
        "sarif_blockers": 0,
        "commit_sha": ev.commit_sha,
        "verdict": "PASS",
    }

    synth_ev = CollectedEvidence(
        repo_name="synth",
        commit_sha="deadbeef",
        attestation=None,
        sarif=SarifEvidence((), ()),
        specs=SpecEvidence(
            (),
            (
                EarsRequirement("REQ-010", "s.md", "APPROVED", "MUST", "desc match", (), ()),
                EarsRequirement("REQ-011", "s.md", "APPROVED", "MUST", "key-match", ("t",), ()),
            ),
        ),
        calm=CalmEvidence(
            (),
            (),
            (),
            (
                CalmControl("c1", "CALM-DESC", "Name", "Applies to REQ-010 only", (), ()),
                CalmControl("key-match", "CALM-KEY", "Control", "Other", (), ()),
            ),
        ),
        supply_chain=SupplyChainEvidence((), None, None),
    )
    synth_rows = {r.req_id: r for r in build_traceability_rows(synth_ev)}
    assert synth_rows["REQ-010"].linked_controls == ("CALM-DESC",)
    assert synth_rows["REQ-010"].verdict == "CONDITIONAL"
    assert synth_rows["REQ-011"].linked_controls == ("CALM-KEY",)
    assert synth_rows["REQ-011"].verdict == "PASS"

    payloads = [
        "=cmd|'/C calc'!A0",
        "+2+3+cmd|' /C calc'!A0",
        "-2+3",
        "@SUM(1+1)",
        "\t=1+1",
        "\r=1+1",
    ]
    for raw in payloads:
        assert sanitize_csv_cell(raw) == f"'{raw}"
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


def test_verdict_and_reports_cover_en_es_labels_and_ci_gate_states(tmp_path: Path) -> None:
    nominal = create_nominal_repo(tmp_path / "pass-repo")
    ev_pass = collect_all_evidence(nominal, attestation_key=FAKE_ATTESTATION_KEY)
    assert compute_overall_verdict(ev_pass) == "PASS"
    rows_pass = build_traceability_rows(ev_pass)
    assert all(row.verdict == "PASS" for row in rows_pass)
    trace_json = build_traceability_json(ev_pass, rows_pass)
    assert trace_json["total_requirements"] == 2

    md_en = render_executive_report(ReportContext(ev_pass, rows_pass, "PASS", FIXED_TS, "en"))
    md_es = render_executive_report(ReportContext(ev_pass, rows_pass, "PASS", FIXED_TS, "es"))
    for token in (
        "QA-11X Executive Audit Report",
        "Evidence Inventory",
        "PR Verdict Attestation",
        "CI Verification Gate",
        "Active SARIF Findings",
        "Suppressed SARIF Findings",
        "EARS Requirements",
        "FINOS CALM Architecture",
        "CycloneDX SBOMs",
        "VEX / OpenVEX Statements",
        "Fleet Lock Images",
        "Security Control Findings (DISA STIG V6R5 / OWASP ASVS 5.0)",
        "No active non-suppressed SARIF findings detected.",
        "Requirement Traceability Summary",
        "Cryptographic Integrity",
        "SLSA v1/v1.1 VSA",
    ):
        assert token in md_en
    for token in (
        "Informe Ejecutivo de Auditoría QA-11X",
        "Inventario de Evidencias",
        "Atestación de Veredicto PR",
        "Compuerta de Verificación CI",
        "Hallazgos SARIF Activos",
        "Hallazgos SARIF Suprimidos",
        "Requisitos EARS",
        "Arquitectura FINOS CALM",
        "SBOMs CycloneDX",
        "Declaraciones VEX / OpenVEX",
        "Imágenes Fleet Lock",
        "Hallazgos de Controles de Seguridad (DISA STIG V6R5 / OWASP ASVS 5.0)",
        "No se detectaron hallazgos SARIF activos sin supresión.",
        "Resumen de Trazabilidad de Requisitos",
        "Integridad Criptográfica",
    ):
        assert token in md_es

    virgin = create_virgin_repo(tmp_path / "virgin-repo")
    ev_virgin = collect_all_evidence(virgin)
    assert compute_overall_verdict(ev_virgin) == "CONDITIONAL"
    md_virgin_en = render_executive_report(
        ReportContext(ev_virgin, (), "CONDITIONAL", FIXED_TS, "en")
    )
    md_virgin_es = render_executive_report(
        ReportContext(ev_virgin, (), "CONDITIONAL", FIXED_TS, "es")
    )
    assert "Not present" in md_virgin_en
    assert "No EARS specification files found" in md_virgin_en
    assert "No presente" in md_virgin_es
    assert "No se encontraron especificaciones EARS" in md_virgin_es


def test_blocked_and_conditional_verdicts_across_sarif_ci_gate_and_supply_chain(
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
    assert rows[1].verdict == "PASS"
    oscal = build_oscal_assessment_results(ev_blocked, FIXED_TS)
    assert validate_oscal_113(oscal) == []
    md = render_executive_report(ReportContext(ev_blocked, rows, "BLOCKED", FIXED_TS, "en"))
    assert "APSC-DV-001350" in md

    ci_fail_repo = create_nominal_repo(tmp_path / "ci-fail")
    write_json(
        ci_fail_repo / ".agents/artifacts/ci_gate_result.json",
        make_ci_gate_payload(verdict="FAIL", exit_code=1),
    )
    assert compute_overall_verdict(collect_all_evidence(ci_fail_repo, FAKE_ATTESTATION_KEY)) == (
        "BLOCKED"
    )

    ci_skip_repo = create_nominal_repo(tmp_path / "ci-skip")
    write_json(
        ci_skip_repo / ".agents/artifacts/ci_gate_result.json",
        make_ci_gate_payload(verdict="SKIPPED", exit_code=0, skipped_gates=1),
    )
    assert compute_overall_verdict(collect_all_evidence(ci_skip_repo, FAKE_ATTESTATION_KEY)) == (
        "CONDITIONAL"
    )

    cond_repo = create_nominal_repo(tmp_path / "cond-vex")
    write_json(cond_repo / ".openvex.json", {"statements": [{"status": "affected"}]})
    assert compute_overall_verdict(collect_all_evidence(cond_repo, FAKE_ATTESTATION_KEY)) == (
        "CONDITIONAL"
    )

    cond_fleet = create_nominal_repo(tmp_path / "cond-fleet")
    write_json(
        cond_fleet / "fleet.lock.json",
        {"schema_version": "1.0", "images": [{"id": "a", "certified": False}]},
    )
    assert compute_overall_verdict(collect_all_evidence(cond_fleet, FAKE_ATTESTATION_KEY)) == (
        "CONDITIONAL"
    )

    cond_draft = create_nominal_repo(tmp_path / "cond-draft")
    (cond_draft / "docs/specs/features/draft.spec.md").write_text(
        "- **Status:** DRAFT\n- **REQ-099** `[MUST]`: THE SYSTEM SHALL log events.\n",
        encoding="utf-8",
    )
    ev_draft = collect_all_evidence(cond_draft, FAKE_ATTESTATION_KEY)
    assert compute_overall_verdict(ev_draft) == "CONDITIONAL"
    draft_rows = [r for r in build_traceability_rows(ev_draft) if r.req_id == "REQ-099"]
    assert draft_rows[0].verdict == "CONDITIONAL"
