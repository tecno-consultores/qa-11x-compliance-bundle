# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""Trimodal unit tests for `collectors.py` (Virgin / Nominal / Degraded)."""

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
    assert evidence.sarif.findings == ()
    assert evidence.specs.requirements == ()
    assert evidence.calm.nodes == ()
    assert evidence.supply_chain.sboms == ()
    assert evidence.supply_chain.openvex is None
    assert evidence.supply_chain.fleet_lock is None
    assert evidence.all_source_digests() == ()


def test_collect_nominal_repo_full_evidence_and_redaction(tmp_path: Path) -> None:
    repo = create_nominal_repo(tmp_path / "nominal")
    evidence = collect_all_evidence(repo, attestation_key=FAKE_ATTESTATION_KEY)

    assert evidence.attestation is not None
    assert evidence.attestation.sha256_verified is True
    assert evidence.attestation.hmac_status == "verified"
    assert evidence.attestation.diff_line_coverage_pct == 98.5
    assert len(evidence.sarif.findings) == 1
    finding = evidence.sarif.findings[0]
    assert finding.is_suppressed is True
    assert "SHOULD_NEVER_BE_EMBEDDED" not in finding.message
    assert "fake-secret-token-12345678" not in finding.message
    assert "/home/alice" not in finding.message
    assert len(evidence.specs.requirements) == 2
    assert evidence.specs.requirements[0].test_refs == ("tests/test_audit.unit.py:L10",)
    assert len(evidence.calm.nodes) == 2
    assert len(evidence.calm.relationships) == 1
    assert len(evidence.calm.controls) == 2
    assert len(evidence.supply_chain.sboms) == 1
    assert evidence.supply_chain.openvex is not None
    assert evidence.supply_chain.fleet_lock is not None
    assert evidence.supply_chain.fleet_lock.certified_images == 1
    assert len(evidence.all_source_digests()) == 7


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


def test_collectors_handle_malformed_roots_and_edge_cases(tmp_path: Path) -> None:
    missing_dir = tmp_path / "missing"
    with pytest.raises(ComplianceBundleError, match="not a directory"):
        collect_all_evidence(missing_dir)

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

    bad_sc = tmp_path / "bad-sc"
    write_json(bad_sc / "root.cdx.json", ["bad"])
    with pytest.raises(ComplianceBundleError, match="CycloneDX"):
        collect_supply_chain(bad_sc)

    bad_vex = tmp_path / "bad-vex"
    write_json(bad_vex / ".openvex.json", ["bad"])
    with pytest.raises(ComplianceBundleError, match="OpenVEX"):
        collect_supply_chain(bad_vex)

    bad_fleet = tmp_path / "bad-fleet"
    write_json(bad_fleet / "dist/fleet.lock.json", ["bad"])
    with pytest.raises(ComplianceBundleError, match=r"fleet\.lock\.json"):
        collect_supply_chain(bad_fleet)


def test_collect_sarif_level_mapping_and_detached_git_head(tmp_path: Path) -> None:
    repo = tmp_path / "sarif-levels"
    (repo / ".git").mkdir(parents=True)
    (repo / ".git/HEAD").write_text(f"{SAMPLE_HEAD_SHA}\n", encoding="utf-8")
    write_json(
        repo / ".agents/.cache/sarif/scan.sarif",
        {
            "version": "2.1.0",
            "runs": [
                {
                    "results": [
                        {
                            "ruleId": "SEC-03",
                            "level": "error",
                            "message": {"text": "Shell injection risk"},
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": "file://./src/run.py"},
                                        "region": {"startLine": 12},
                                    }
                                }
                            ],
                        },
                        {"ruleId": "QA-COV-01", "level": "note", "message": "Coverage note"},
                    ]
                }
            ],
        },
    )
    ev = collect_all_evidence(repo, repo_name="custom-name")
    assert ev.repo_name == "custom-name"
    assert ev.commit_sha == SAMPLE_HEAD_SHA
    by_rule = {item.rule_id: item for item in ev.sarif.findings}
    assert by_rule["SEC-03"].severity == "HIGH"
    assert by_rule["SEC-03"].artifact_uri == "src/run.py"
    assert by_rule["QA-COV-01"].severity == "LOW"
    assert by_rule["QA-COV-01"].artifact_uri == "."
    assert json.loads(json.dumps(by_rule["QA-COV-01"].start_line)) is None
