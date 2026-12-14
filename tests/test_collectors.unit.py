# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""Trimodal unit tests for `collectors.py` covering REQ-001 (R1/R5) and REQ-003 (R6)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from bundle_fixtures import (
    FAKE_ATTESTATION_KEY,
    SAMPLE_HEAD_SHA,
    create_nominal_repo,
    create_virgin_repo,
    make_attestation_payload,
    make_ci_gate_payload,
    write_json,
)
from compliance_bundle._security import (
    AttestationError,
    ComplianceBundleError,
    DuplicateJsonKeyError,
    PathContainmentError,
)
from compliance_bundle.collectors import (
    collect_all_evidence,
    collect_attestation,
    collect_calm,
    collect_ci_gate,
    collect_sarif,
    collect_supply_chain,
)


def test_collect_virgin_repo_without_artifacts(tmp_path: Path) -> None:
    repo = create_virgin_repo(tmp_path / "virgin")
    git_dir = repo / ".git" / "refs" / "heads"
    git_dir.mkdir(parents=True)
    (repo / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (git_dir / "main").write_text(f"{SAMPLE_HEAD_SHA}\n", encoding="utf-8")

    evidence = collect_all_evidence(repo)
    assert evidence.repo_name == "virgin"
    assert evidence.commit_sha == SAMPLE_HEAD_SHA
    assert evidence.attestation is None
    assert evidence.ci_gate is None
    assert evidence.sarif.findings == ()
    assert evidence.specs.requirements == ()
    assert evidence.calm.nodes == ()
    assert evidence.supply_chain.sboms == ()
    assert evidence.supply_chain.openvex is None
    assert evidence.supply_chain.fleet_lock is None
    assert evidence.all_source_digests() == ()


def test_req_001_nominal_repo_r1_r5_ci_gate_and_redaction(tmp_path: Path) -> None:
    # REQ-001: R5 sbom.cyclonedx.json + *.cdx.json, architecture/calm.json, ci_gate, R1 null
    repo = create_nominal_repo(tmp_path / "nominal")
    write_json(
        repo / "architecture/calm.json",
        {"nodes": [{"unique-id": "root-calm", "node-type": "system", "name": "Root"}]},
    )
    write_json(
        repo / "sbom/extra.cdx.json",
        {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []},
    )
    write_json(
        repo / "sbom/extra.openvex.json",
        {
            "@context": "https://openvex.dev/ns/v0.2.0",
            "statements": [{"vulnerability": "CVE-2026-0009", "status": "fixed"}],
        },
    )
    evidence = collect_all_evidence(repo, attestation_key=FAKE_ATTESTATION_KEY)

    assert evidence.attestation is not None
    assert evidence.attestation.sha256_verified is True
    assert evidence.attestation.hmac_status == "verified"
    assert evidence.attestation.manifest_sha256 == "f" * 64
    assert evidence.ci_gate is not None
    assert evidence.ci_gate.schema_version == "1.0.0"
    assert evidence.ci_gate.provider == "gitlab"
    assert len(evidence.sarif.findings) == 1
    finding = evidence.sarif.findings[0]
    assert finding.is_suppressed is True
    assert finding.severity == "LOW"
    assert finding.fingerprint is not None
    assert "fake-secret-token-12345678" not in finding.message
    assert "npm_fakeTokenValue9999" not in finding.message
    assert "/home/alice" not in finding.message
    assert len(evidence.calm.source_files) == 2
    assert len(evidence.supply_chain.sboms) == 2
    assert len(evidence.supply_chain.openvex_docs) == 2
    assert len(evidence.supply_chain.vex_statements) == 3
    assert len(evidence.all_source_digests()) == 11


def test_req_001_attestation_r1_null_manifest_and_fail_closed_validation(tmp_path: Path) -> None:
    # REQ-001: accept manifest_sha256: null (R1) and reject invalid hex or schema_version
    repo = tmp_path / "r1-att"
    att_path = repo / ".agents/artifacts/pr_verdict_attestation.json"
    null_manifest_doc = make_attestation_payload(manifest_sha256=None)
    write_json(att_path, null_manifest_doc)
    att = collect_attestation(repo, attestation_key=FAKE_ATTESTATION_KEY)
    assert att is not None
    assert att.manifest_sha256 is None

    bad_manifest = make_attestation_payload(manifest_sha256="not-64-hex")
    write_json(att_path, bad_manifest)
    with pytest.raises(AttestationError, match="manifest_sha256"):
        collect_attestation(repo, attestation_key=FAKE_ATTESTATION_KEY)

    bad_ver = make_attestation_payload()
    bad_ver["schema_version"] = "1"
    write_json(att_path, bad_ver)
    with pytest.raises(AttestationError, match="schema_version"):
        collect_attestation(repo, attestation_key=FAKE_ATTESTATION_KEY)


def test_collect_attestation_degraded_tampered_hmac_and_sha(tmp_path: Path) -> None:
    repo = tmp_path / "degraded-att"
    att_path = repo / ".agents/artifacts/pr_verdict_attestation.json"
    doc = make_attestation_payload(hmac_key=FAKE_ATTESTATION_KEY)
    doc["hmac_sha256"] = "0" * 64
    write_json(att_path, doc)

    with pytest.raises(AttestationError, match="HMAC-SHA256 verification failed"):
        collect_attestation(repo, attestation_key=FAKE_ATTESTATION_KEY)

    unverified = collect_attestation(repo, attestation_key=None)
    assert unverified is not None
    assert unverified.hmac_status == "present_unverified"

    unsigned = make_attestation_payload(hmac_key=None)
    write_json(att_path, unsigned)
    assert collect_attestation(repo, attestation_key=None) is not None
    with pytest.raises(AttestationError, match="missing hmac_sha256"):
        collect_attestation(repo, attestation_key=FAKE_ATTESTATION_KEY)

    unsigned["attestation_sha256"] = "0" * 64
    write_json(att_path, unsigned)
    with pytest.raises(AttestationError, match="SHA-256 digest mismatch"):
        collect_attestation(repo, attestation_key=None)


def test_collectors_reject_duplicate_json_key_and_symlink_escape(tmp_path: Path) -> None:
    repo = tmp_path / "degraded-sec"
    sarif_dir = repo / ".agents/artifacts"
    sarif_dir.mkdir(parents=True)
    (sarif_dir / "dup.sarif").write_text('{"runs": [], "runs": []}\n', encoding="utf-8")

    with pytest.raises(DuplicateJsonKeyError, match="Duplicate JSON key"):
        collect_sarif(repo)

    (sarif_dir / "dup.sarif").unlink()
    outside = tmp_path / "outside.sarif"
    outside.write_text('{"runs": []}\n', encoding="utf-8")
    (sarif_dir / "escape.sarif").symlink_to(outside)

    with pytest.raises(PathContainmentError, match="SEC-PATH-01"):
        collect_sarif(repo)


def test_req_001_malformed_roots_ci_gate_and_fleet_lock_schema_versions(tmp_path: Path) -> None:
    # REQ-001: fail closed on non-object roots or unsupported schema_version
    with pytest.raises(ComplianceBundleError, match="not a directory"):
        collect_all_evidence(tmp_path / "missing")

    repo = tmp_path / "edge"
    write_json(repo / ".agents/artifacts/pr_verdict_attestation.json", ["not-a-dict"])
    with pytest.raises(AttestationError, match="JSON object"):
        collect_attestation(repo)

    write_json(repo / ".agents/.cache/sarif/bad.sarif", ["bad"])
    with pytest.raises(ComplianceBundleError, match="SARIF root"):
        collect_sarif(repo)

    write_json(repo / "architecture/bad.calm.json", ["bad"])
    with pytest.raises(ComplianceBundleError, match="CALM document"):
        collect_calm(repo)

    bad_ci = tmp_path / "bad-ci"
    write_json(bad_ci / ".agents/artifacts/ci_gate_result.json", {"schema_version": "2.0.0"})
    with pytest.raises(ComplianceBundleError, match="schema_version"):
        collect_ci_gate(bad_ci)

    bad_ci_verdict = tmp_path / "bad-ci-verdict"
    bad_payload = make_ci_gate_payload()
    bad_payload["verdict"] = ""
    write_json(bad_ci_verdict / ".agents/artifacts/ci_gate_result.json", bad_payload)
    with pytest.raises(ComplianceBundleError, match="verdict"):
        collect_ci_gate(bad_ci_verdict)

    bad_ci_int = tmp_path / "bad-ci-int"
    bad_int_payload = make_ci_gate_payload()
    bad_int_payload["exit_code"] = True
    write_json(bad_ci_int / ".agents/artifacts/ci_gate_result.json", bad_int_payload)
    with pytest.raises(ComplianceBundleError, match="integer"):
        collect_ci_gate(bad_ci_int)


def test_req_001_supply_chain_malformed_inputs(tmp_path: Path) -> None:
    # REQ-001: reject malformed CycloneDX, OpenVEX, and fleet.lock versions
    bad_sc = tmp_path / "bad-sc"
    write_json(bad_sc / "root.cdx.json", ["bad"])
    with pytest.raises(ComplianceBundleError, match="CycloneDX"):
        collect_supply_chain(bad_sc)

    bad_cdx_vulns = tmp_path / "bad-cdx-vulns"
    write_json(bad_cdx_vulns / "sbom.cyclonedx.json", {"vulnerabilities": "not-a-list"})
    with pytest.raises(ComplianceBundleError, match="vulnerabilities"):
        collect_supply_chain(bad_cdx_vulns)

    bad_vex = tmp_path / "bad-vex"
    write_json(bad_vex / ".openvex.json", ["bad"])
    with pytest.raises(ComplianceBundleError, match="OpenVEX"):
        collect_supply_chain(bad_vex)

    bad_vex_stmts = tmp_path / "bad-vex-stmts"
    write_json(bad_vex_stmts / ".openvex.json", {"statements": "bad"})
    with pytest.raises(ComplianceBundleError, match="statements"):
        collect_supply_chain(bad_vex_stmts)

    bad_fleet = tmp_path / "bad-fleet"
    write_json(bad_fleet / "dist/fleet.lock.json", {"schema_version": "9.9"})
    with pytest.raises(ComplianceBundleError, match="schema_version"):
        collect_supply_chain(bad_fleet)


def test_req_003_sarif_r6_precedence_rejected_suppression_and_detached_head(
    tmp_path: Path,
) -> None:
    # REQ-003: R6 4-level precedence (INFO->LOW, guarded float, rule props, level, rejected)
    repo = tmp_path / "sarif-r6"
    (repo / ".git").mkdir(parents=True)
    (repo / ".git/HEAD").write_text(f"{SAMPLE_HEAD_SHA}\n", encoding="utf-8")
    write_json(
        repo / ".agents/.cache/sarif/scan.sarif",
        {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "scanner",
                            "rules": [
                                {"id": "RULE-CVSS", "properties": {"security-severity": "9.5"}},
                                {"id": "RULE-DEF", "defaultConfiguration": {"level": "error"}},
                                {"id": "RULE-INFO", "properties": {"severity": "INFO"}},
                            ],
                        }
                    },
                    "results": [
                        {
                            "ruleId": "SEC-03",
                            "level": "note",
                            "properties": {"security-severity": "7.5"},
                            "message": {"text": "CVSS high override"},
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": "file://./src/run.py"},
                                        "region": {"startLine": 12},
                                    }
                                }
                            ],
                            "suppressions": [{"kind": "inSource", "status": "rejected"}],
                        },
                        {
                            "ruleId": "RULE-CVSS",
                            "properties": {"security-severity": "NaN"},
                            "message": {"text": "Falls through non-finite float to rule CVSS"},
                        },
                        {
                            "ruleId": "RULE-DEF",
                            "properties": {"security-severity": "not-a-number"},
                            "message": {"text": "Falls through bad string to rule default level"},
                        },
                        {"ruleId": "RULE-INFO", "message": {"text": "Rule INFO maps to LOW"}},
                        {"ruleId": "QA-COV-01", "level": "none", "message": "None maps to LOW"},
                    ],
                }
            ],
        },
    )
    ev = collect_all_evidence(repo, repo_name="custom-name")
    assert ev.repo_name == "custom-name"
    assert ev.commit_sha == SAMPLE_HEAD_SHA
    by_rule = {item.rule_id: item for item in ev.sarif.findings}
    assert by_rule["SEC-03"].severity == "HIGH"
    assert by_rule["SEC-03"].is_suppressed is False
    assert by_rule["SEC-03"].artifact_uri == "src/run.py"
    assert by_rule["RULE-CVSS"].severity == "CRITICAL"
    assert by_rule["RULE-DEF"].severity == "HIGH"
    assert by_rule["RULE-INFO"].severity == "LOW"
    assert by_rule["QA-COV-01"].severity == "LOW"
    assert json.loads(json.dumps(by_rule["QA-COV-01"].start_line)) is None


@pytest.mark.parametrize("bad_key", ["snippet", "contextRegion", "contents", "rendered"])
def test_req_003_sarif_rejects_forbidden_source_keys(tmp_path: Path, bad_key: str) -> None:
    # REQ-003: fail closed on embedded source-code fields in SARIF (SEC-06)
    repo = tmp_path / f"bad-sarif-{bad_key}"
    write_json(
        repo / ".agents/artifacts/leak.sarif",
        {
            "version": "2.1.0",
            "runs": [
                {
                    "results": [
                        {
                            "ruleId": "SEC-10",
                            "message": {"text": "Leak"},
                            bad_key: {"text": "RAW_SOURCE_CODE"},
                        }
                    ]
                }
            ],
        },
    )
    with pytest.raises(ComplianceBundleError, match="SEC-06"):
        collect_sarif(repo)


@pytest.mark.parametrize(
    "bad_uri",
    [
        "../etc/passwd",
        "%2e%2e/secret.py",
        "/etc/passwd",
        "file:///etc/passwd",
        "C:/secret.txt",
        "bad\x00path.py",
        "src\\win.py",
    ],
)
def test_req_003_sarif_rejects_path_traversal_uris(tmp_path: Path, bad_uri: str) -> None:
    # REQ-003: fail closed on path traversal or absolute SARIF URIs (SEC-PATH-01)
    repo = tmp_path / "bad-uri"
    write_json(
        repo / ".agents/artifacts/traversal.sarif",
        {
            "version": "2.1.0",
            "runs": [
                {
                    "results": [
                        {
                            "ruleId": "SEC-03",
                            "message": {"text": "Traversal"},
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": bad_uri},
                                        "region": {"startLine": 1},
                                    }
                                }
                            ],
                        }
                    ]
                }
            ],
        },
    )
    with pytest.raises(PathContainmentError, match="SEC-PATH-01"):
        collect_sarif(repo)


def test_req_003_sarif_cvss_medium_low_bool_and_dot_uri(tmp_path: Path) -> None:
    # REQ-003: cover MEDIUM/LOW CVSS bands, bool fallthrough, and empty/dot URI normalization
    repo = tmp_path / "sarif-bands"
    write_json(
        repo / ".agents/artifacts/bands.sarif",
        {
            "version": "2.1.0",
            "runs": [
                {
                    "results": [
                        {
                            "ruleId": "MED-RULE",
                            "properties": {"security-severity": 5.5},
                            "message": {"text": "Medium CVSS"},
                            "locations": [{"physicalLocation": {"artifactLocation": {"uri": "."}}}],
                        },
                        {
                            "ruleId": "LOW-RULE",
                            "properties": {"security-severity": "2.1"},
                            "message": {"text": "Low CVSS"},
                            "locations": [
                                {"physicalLocation": {"artifactLocation": {"uri": "./"}}}
                            ],
                        },
                        {
                            "ruleId": "BOOL-RULE",
                            "properties": {"security-severity": True},
                            "level": "warning",
                            "message": {"text": "Bool CVSS falls through to level"},
                        },
                    ]
                }
            ],
        },
    )
    by_rule = {item.rule_id: item for item in collect_sarif(repo).findings}
    assert by_rule["MED-RULE"].severity == "MEDIUM"
    assert by_rule["MED-RULE"].artifact_uri == "."
    assert by_rule["LOW-RULE"].severity == "LOW"
    assert by_rule["LOW-RULE"].artifact_uri == "."
    assert by_rule["BOOL-RULE"].severity == "MEDIUM"
