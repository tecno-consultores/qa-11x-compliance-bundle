# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""High-precision boundary and contract unit tests for mutation resilience (REQ-001..006)."""

from __future__ import annotations

from pathlib import Path

import pytest

from bundle_fixtures import (
    FAKE_ATTESTATION_KEY,
    FIXED_TS,
    SAMPLE_HEAD_SHA,
    create_nominal_repo,
    make_attestation_payload,
    write_json,
)
from compliance_bundle._models import (
    CalmControl,
    CalmEvidence,
    CalmNode,
    CalmRelationship,
    CollectedEvidence,
    SarifEvidence,
    SarifFinding,
    SarifSuppression,
    SpecEvidence,
    SupplyChainEvidence,
    VexStatement,
)
from compliance_bundle._oscal_vex import (
    ASSESSMENT_PLAN_HREF,
    build_back_matter,
    build_ci_gate_observation,
    build_vex_risks,
)
from compliance_bundle._sarif_validate import (
    assert_no_forbidden_sarif_keys,
    resolve_sarif_severity_r6,
    validate_sarif_uri,
)
from compliance_bundle._security import (
    AttestationError,
    ComplianceBundleError,
    PathContainmentError,
    redact_text,
    resolve_contained_path,
    sha256_bytes,
    sha256_file,
)
from compliance_bundle.collectors import (
    collect_all_evidence,
    collect_attestation,
    collect_calm,
    collect_ci_gate,
    collect_sarif,
    collect_specs,
    collect_supply_chain,
)


def test_oscal_vex_back_matter_ci_obs_and_risk_statuses_exact(tmp_path: Path) -> None:
    # REQ-002: exact back-matter, CI gate obs, and all 5 VEX->OSCAL risk status mappings
    repo = create_nominal_repo(tmp_path / "vex-exact")
    ev = collect_all_evidence(repo, attestation_key=FAKE_ATTESTATION_KEY)
    seed = f"oscal:{ev.repo_name}:{ev.commit_sha}:{FIXED_TS}"
    ap_href, res_map, back_matter = build_back_matter(ev, seed)
    ap_res = back_matter["resources"][0]
    assert ap_href == f"#{ap_res['uuid']}"
    expected_ap_desc = "Deterministic local-first QA-11X DevSecOps assessment plan anchor."
    assert ap_res["description"] == expected_ap_desc
    ap_seed = f"qa-11x-assessment-plan:{ev.repo_name}:{ev.commit_sha}".encode()
    expected_ap_hash = sha256_bytes(ap_seed)
    assert ap_res["rlinks"] == [
        {
            "href": ASSESSMENT_PLAN_HREF,
            "hashes": [{"algorithm": "SHA-256", "value": expected_ap_hash}],
        }
    ]
    ci_rel = ".agents/artifacts/ci_gate_result.json"
    ci_res = next(r for r in back_matter["resources"] if r["title"] == ci_rel)
    assert ci_res["description"] == f"Collected read-only QA-11X evidence artifact: {ci_rel}"
    assert ci_res["rlinks"][0]["hashes"][0]["value"] == sha256_file(repo / ci_rel)

    assert ev.ci_gate is not None
    obs_no_rel = build_ci_gate_observation("p", ev.ci_gate, FIXED_TS, {})
    assert "relevant-evidence" not in obs_no_rel
    assert obs_no_rel["description"] == (
        "CI gate verdict=PASS (provider=gitlab, tier=enterprise, "
        "blast_plan=pr-targeted, exit_code=0, skipped=0)."
    )
    assert obs_no_rel["methods"] == ["EXAMINE", "TEST"]
    assert obs_no_rel["collected"] == FIXED_TS
    assert res_map[ci_rel] == ci_res["uuid"]


def test_oscal_vex_risk_correlation_and_status_matrix() -> None:
    # REQ-002: exact VEX risk descriptions, statements, props, and SARIF boundary matching
    stmts = (
        VexStatement("CVE-2026-1111", "affected", "vuln", "Active bug", "openvex-0.2.0", "a.json"),
        VexStatement("CVE-2026-2222", "under_investigation", "", "", "cyclonedx-vex", "b.json"),
        VexStatement("CVE-2026-3333", "not_affected", "unused", "", "openvex-0.2.0", "c.json"),
        VexStatement("CVE-2026-4444", "fixed", "", "Patched", "cyclonedx-vex", "d.json"),
        VexStatement("UNKNOWN", "other", "", "", "openvex-0.2.0", "e.json"),
    )
    findings = (
        SarifFinding("CVE-2026-1111", "HIGH", "Direct rule match", "a.py", 1, "s.sarif", ()),
        SarifFinding("SEC-09", "HIGH", "Mentions CVE-2026-2222 in text", "b.py", 2, "s.sarif", ()),
        SarifFinding("SEC-09", "HIGH", "Prefix CVE-2026-33339 no match", "c.py", 3, "s.sarif", ()),
        SarifFinding(
            "CVE-2026-4444",
            "HIGH",
            "Suppressed finding",
            "d.py",
            4,
            "s.sarif",
            (SarifSuppression("inSource", "accepted", "ok"),),
        ),
        SarifFinding("UNKNOWN", "LOW", "Unknown rule", "e.py", 5, "s.sarif", ()),
    )
    ev = CollectedEvidence(
        repo_name="r",
        commit_sha="abc",
        attestation=None,
        sarif=SarifEvidence((), findings),
        specs=SpecEvidence((), ()),
        calm=CalmEvidence((), (), (), ()),
        supply_chain=SupplyChainEvidence((), None, None, (), stmts),
    )
    risks = build_vex_risks("pref", ev, "obs-1")
    statuses = [r["status"] for r in risks]
    assert statuses == ["open", "investigating", "closed", "closed", "investigating"]
    assert [r["title"] for r in risks] == [
        "CVE-2026-1111 (affected)",
        "CVE-2026-2222 (under_investigation)",
        "CVE-2026-3333 (not_affected)",
        "CVE-2026-4444 (fixed)",
        "UNKNOWN (other)",
    ]
    assert risks[0]["description"] == (
        "VEX (openvex-0.2.0) classifies CVE-2026-1111 as 'affected' "
        "(correlated with active SARIF finding). Details: Active bug"
    )
    assert risks[1]["description"] == (
        "VEX (cyclonedx-vex) classifies CVE-2026-2222 as 'under_investigation' "
        "(correlated with active SARIF finding)."
    )
    assert risks[1]["statement"] == (
        "CVE-2026-2222 exploitability status is 'under_investigation' "
        "(justification=unspecified, source=b.json)."
    )
    assert risks[0]["related-observations"] == [{"observation-uuid": "obs-1"}]
    assert [r["props"][4]["value"] for r in risks] == ["true", "true", "false", "false", "false"]


def test_collect_vex_ci_all_cdx_states_openvex_variants_and_ci_defaults(tmp_path: Path) -> None:
    # REQ-001: all CycloneDX VEX states, OpenVEX shapes, and ci_gate defaults/errors
    repo = tmp_path / "vex-ci"
    long_detail = "D" * 300
    write_json(
        repo / "sbom.cyclonedx.json",
        {
            "vulnerabilities": [
                {
                    "id": " cve-2026-01 ",
                    "analysis": {"state": "false_positive", "detail": long_detail},
                    "affects": [{"ref": "pkg:b"}, {"ref": "pkg:a"}, {"ref": ""}, "skip"],
                },
                {"id": "CVE-2026-02", "analysis": {"state": "resolved"}, "description": "fixed"},
                {"id": "CVE-2026-03", "analysis": {"state": "resolved_with_pedigree"}},
                {"id": "CVE-2026-04", "analysis": {"state": "exploitable"}},
                {"id": "CVE-2026-05", "analysis": {"state": "in_triage"}},
                {"id": "", "analysis": {"state": "novel"}},
                "ignored-non-dict",
            ]
        },
    )
    write_json(
        repo / ".openvex.json",
        {
            "statements": [
                {
                    "vulnerability": {"@id": "cve-2026-90"},
                    "status": "affected",
                    "action_statement": "Patch now",
                    "products": [{"@id": "pkg:z"}, "pkg:a", ""],
                },
                {"vulnerability": "cve-2026-91", "status": "fixed", "impact_statement": "Done"},
                {"vulnerability": "", "status": ""},
                "ignored",
            ]
        },
    )
    write_json(
        repo / ".agents/artifacts/ci_gate_result.json",
        {"schema_version": "1.0.0", "verdict": " pass "},
    )
    sc = collect_supply_chain(repo)
    assert sc.sboms[0].bom_format == "CycloneDX"
    assert sc.sboms[0].spec_version == "unknown"
    assert sc.sboms[0].component_count == 0
    by_id = {(s.vulnerability_id, s.source_format): s for s in sc.vex_statements}
    assert by_id[("CVE-2026-01", "cyclonedx-vex")].status == "not_affected"
    assert len(by_id[("CVE-2026-01", "cyclonedx-vex")].detail) == 240
    assert by_id[("CVE-2026-01", "cyclonedx-vex")].products == ("pkg:a", "pkg:b")
    assert by_id[("CVE-2026-02", "cyclonedx-vex")].status == "fixed"
    assert by_id[("CVE-2026-02", "cyclonedx-vex")].detail == "fixed"
    assert by_id[("CVE-2026-03", "cyclonedx-vex")].status == "fixed"
    assert by_id[("CVE-2026-04", "cyclonedx-vex")].status == "affected"
    assert by_id[("CVE-2026-05", "cyclonedx-vex")].status == "under_investigation"
    assert by_id[("UNKNOWN", "cyclonedx-vex")].status == "unknown"
    assert by_id[("CVE-2026-90", "openvex-0.2.0")].products == ("pkg:a", "pkg:z")
    assert by_id[("CVE-2026-90", "openvex-0.2.0")].detail == "Patch now"
    assert by_id[("CVE-2026-91", "openvex-0.2.0")].detail == "Done"
    assert by_id[("UNKNOWN", "openvex-0.2.0")].status == "unknown"

    ci = collect_ci_gate(repo)
    assert ci is not None
    assert (ci.provider, ci.tier, ci.lang, ci.blast_plan_tier, ci.graph) == (
        "local",
        "standard",
        "en",
        "unknown",
        "SKIPPED",
    )
    assert (ci.estimated_savings_pct, ci.skipped_gates, ci.exit_code, ci.verdict) == (
        0,
        0,
        0,
        "PASS",
    )
    assert (ci.sarif_path, ci.verdict_sha, ci.exports) == ("", "", "")


def test_collect_calm_fleet_and_specs_exact_defaults_and_sorting(tmp_path: Path) -> None:
    # REQ-001 / REQ-003: CALM fallbacks, fleet.lock dist/ lookup, spec priority & control tokens
    repo = tmp_path / "calm-specs"
    write_json(
        repo / "architecture/calm.json",
        {
            "nodes": [
                {"unique-id": "z-node", "node-type": "service", "name": "Z"},
                {"unique-id": "a-node", "node-type": "database", "name": "A"},
                "ignore",
            ],
            "relationships": [
                {
                    "unique-id": "rel-2",
                    "metadata": {"protocol": "gRPC"},
                    "relationship-type": {
                        "connects": {
                            "source": {"node": "z-node"},
                            "destination": {"node": "a-node"},
                        }
                    },
                },
                {
                    "unique-id": "rel-1",
                    "relationship-type": {
                        "connects": {
                            "source": {"node": "a-node"},
                            "destination": {"node": "z-node"},
                        }
                    },
                },
            ],
            "controls": {
                "fallback-ctrl": {"description": "Fallback desc", "nodes": ["a-node"]},
                "ignored-non-dict": "nope",
            },
        },
    )
    write_json(
        repo / "dist/fleet.lock.json",
        {
            "schema_version": "1.0",
            "manifest_sha256": "sha256:" + ("1" * 64),
            "images": [{"id": "i1", "certified": True}, {"id": "i2", "certified": False}, "skip"],
        },
    )
    spec_path = repo / "docs/specs/features/multi.spec.md"
    spec_path.parent.mkdir(parents=True)
    spec_path.write_text(
        "# No Status Header\n\n"
        f"- **REQ-002** `[SHOULD]`: Check SEC-CI-ACTION-REF UI-11X-01 CALM-TEST-1 {'x' * 260}\n"
        "- **REQ-001**: Default MUST enforces SEC-01 and QA-PG17-RLS.\n\n"
        "| `REQ-001` | MUST | PASS | `src/a.py:L1` | `tests/b.py:L2`, `tests/a.py:L1` | ok |\n",
        encoding="utf-8",
    )

    calm = collect_calm(repo)
    assert calm.nodes == (CalmNode("a-node", "database", "A"), CalmNode("z-node", "service", "Z"))
    assert calm.relationships == (
        CalmRelationship("rel-1", "a-node", "z-node", "unspecified"),
        CalmRelationship("rel-2", "z-node", "a-node", "gRPC"),
    )
    expected_ctrl = CalmControl(
        "fallback-ctrl", "FALLBACK-CTRL", "fallback-ctrl", "Fallback desc", ("a-node",), ()
    )
    assert calm.controls == (expected_ctrl,)

    sc = collect_supply_chain(repo)
    assert sc.fleet_lock is not None
    assert sc.fleet_lock.source_file == "dist/fleet.lock.json"
    assert sc.fleet_lock.certified_at is None
    assert (sc.fleet_lock.total_images, sc.fleet_lock.certified_images) == (2, 1)

    specs = collect_specs(repo)
    assert [r.req_id for r in specs.requirements] == ["REQ-001", "REQ-002"]
    assert specs.requirements[0].status == "UNKNOWN"
    assert specs.requirements[0].priority == "MUST"
    assert specs.requirements[0].test_refs == ("tests/a.py:L1", "tests/b.py:L2")
    assert specs.requirements[0].referenced_controls == ("QA-PG17-RLS", "SEC-01")
    assert specs.requirements[1].priority == "SHOULD"
    assert len(specs.requirements[1].summary) == 240
    assert specs.requirements[1].referenced_controls == (
        "CALM-TEST-1",
        "SEC-CI-ACTION-REF",
        "UI-11X-01",
    )


def test_sarif_validate_r6_exact_thresholds_precedence_and_uri_errors() -> None:
    # REQ-003: exact CVSS boundaries (9.0/8.9, 7.0/6.9, 4.0/3.9, 0.0, inf) and R6 precedence
    assert resolve_sarif_severity_r6({"properties": {"security-severity": 9.0}}, {}) == "CRITICAL"
    assert resolve_sarif_severity_r6({"properties": {"security-severity": 8.9}}, {}) == "HIGH"
    assert resolve_sarif_severity_r6({"properties": {"security-severity": 7.0}}, {}) == "HIGH"
    assert resolve_sarif_severity_r6({"properties": {"security-severity": 6.9}}, {}) == "MEDIUM"
    assert resolve_sarif_severity_r6({"properties": {"security-severity": 4.0}}, {}) == "MEDIUM"
    assert resolve_sarif_severity_r6({"properties": {"security-severity": 3.9}}, {}) == "LOW"
    assert resolve_sarif_severity_r6({"properties": {"security-severity": 0.0}}, {}) == "LOW"
    inf_res = {"properties": {"security-severity": float("inf")}}
    assert resolve_sarif_severity_r6(inf_res, {}) == "LOW"
    sev_over_cvss = {"properties": {"severity": "LOW", "security-severity": 9.9}}
    assert resolve_sarif_severity_r6(sev_over_cvss, {}) == "LOW"
    rule_sev_over_cvss = {"properties": {"severity": "MEDIUM", "security-severity": 9.8}}
    assert resolve_sarif_severity_r6({"level": "error"}, rule_sev_over_cvss) == "MEDIUM"
    assert resolve_sarif_severity_r6({}, {"defaultConfiguration": {"level": "warning"}}) == "MEDIUM"
    assert resolve_sarif_severity_r6({}, {"defaultConfiguration": {"level": "note"}}) == "LOW"
    assert resolve_sarif_severity_r6({}, {"defaultConfiguration": {"level": "unknown"}}) == "LOW"

    assert validate_sarif_uri("", "s.sarif") == "."
    assert validate_sarif_uri("   ", "s.sarif") == "."
    assert validate_sarif_uri("file://src/a.py", "s.sarif") == "src/a.py"
    with pytest.raises(PathContainmentError, match="Absolute SARIF file URI"):
        validate_sarif_uri("file:///etc/hosts", "s.sarif")
    with pytest.raises(PathContainmentError, match="Drive-qualified SARIF URI"):
        validate_sarif_uri("D:foo/bar.py", "s.sarif")
    with pytest.raises(ComplianceBundleError, match="Forbidden SARIF source-code field 'contents'"):
        assert_no_forbidden_sarif_keys([{"contents": "raw"}], "x.sarif")


def test_collectors_attestation_git_head_and_security_exact_edges(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # REQ-001 / REQ-004: Attestation exact fields, git HEAD fallbacks, env key, SEC-06 patterns
    repo = create_nominal_repo(tmp_path / "att-full")
    monkeypatch.setenv("QA11X_ATTESTATION_KEY", FAKE_ATTESTATION_KEY)
    ev = collect_all_evidence(repo, repo_name="   ")
    assert ev.repo_name == "att-full"
    assert ev.attestation is not None
    att = ev.attestation
    assert att.source_file == ".agents/artifacts/pr_verdict_attestation.json"
    assert att.schema_version == 1
    assert att.generated_at_utc == FIXED_TS
    assert att.git_head_sha == SAMPLE_HEAD_SHA
    assert att.git_tree_sha == "0123456789abcdef0123456789abcdef01234567"
    assert att.worktree_clean is True
    assert att.verdict == "APTO PARA MERGE"
    assert att.risk_level == "BAJO"
    assert att.release_gate_decision == "GO"
    assert att.diff_line_coverage_pct == 98.5
    assert att.diff_branch_coverage_pct == 96.0
    assert att.breaker_blocked is False
    assert att.blocking_reasons == ()

    # Bool schema_version rejected & invalid/missing git HEAD fallbacks
    bad_repo = tmp_path / "bool-att"
    bad_doc = make_attestation_payload()
    bad_doc["schema_version"] = True
    write_json(bad_repo / ".agents/artifacts/pr_verdict_attestation.json", bad_doc)
    with pytest.raises(AttestationError, match="schema_version"):
        collect_attestation(bad_repo)

    git_repo = tmp_path / "git-edge"
    (git_repo / ".git").mkdir(parents=True)
    (git_repo / ".git/HEAD").write_text("ref: refs/heads/missing\n", encoding="utf-8")
    assert collect_all_evidence(git_repo).commit_sha == "UNKNOWN"
    (git_repo / ".git/HEAD").write_text("not-a-valid-sha!\n", encoding="utf-8")
    assert collect_all_evidence(git_repo).commit_sha == "UNKNOWN"

    # SARIF startLine boundaries & empty ruleId/suppression defaults
    write_json(
        git_repo / ".agents/artifacts/edge.sarif",
        {
            "version": "2.1.0",
            "runs": [
                {
                    "results": [
                        {
                            "ruleId": "   ",
                            "message": {"text": "m"},
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": "a.py"},
                                        "region": {"startLine": True},
                                    }
                                }
                            ],
                            "partialFingerprints": {"primaryLocationLineHash": "   "},
                            "suppressions": [{}, "skip"],
                        }
                    ]
                }
            ],
        },
    )
    f0 = collect_sarif(git_repo).findings[0]
    assert f0.rule_id == "UNKNOWN"
    assert f0.start_line is None
    assert f0.fingerprint is None
    assert f0.suppressions == (SarifSuppression("inSource", "accepted", ""),)

    # Extra SEC-06 redaction & absolute inside-root containment
    inside = git_repo / "inside.txt"
    inside.write_text("ok", encoding="utf-8")
    assert resolve_contained_path(git_repo, inside) == inside.resolve()
    pem = "-----BEGIN RSA PRIVATE KEY-----\nSECRET\n-----END RSA PRIVATE KEY-----"
    assert redact_text(pem) == "[REDACTED_PRIVATE_KEY]"
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.abcdefghijkl"
    assert redact_text(jwt) == "[REDACTED_JWT]"
    pair_redacted = redact_text("glpat-fake12345678 AKIA1234567890ABCDEF")
    assert pair_redacted == "[REDACTED_SECRET] [REDACTED_SECRET]"
    home_api = redact_text("/Users/bob/app api_key:fakevalue123")
    assert home_api == "<LOCAL_HOME>/app api_key:[REDACTED]"
