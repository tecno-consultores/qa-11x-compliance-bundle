# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""Unit & mutation-killing tests for v1.1.0 multi-framework OSCAL mappings (REQ-001..REQ-006)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from bundle_fixtures import FAKE_ATTESTATION_KEY, FAKE_SIGNING_KEY, FIXED_TS, create_nominal_repo
from compliance_bundle._security import ComplianceBundleError, parse_json_strict, sha256_file
from compliance_bundle.cli import BuildOptions, build_bundle, main
from compliance_bundle.control_catalog import (
    ALL_FRAMEWORKS,
    DEFAULT_FRAMEWORKS,
    EXTENDED_FRAMEWORKS,
    FRAMEWORK_PROP_NAMES,
    is_default_frameworks,
    list_catalog_controls,
    lookup_control,
    parse_frameworks,
)
from compliance_bundle.oscal_builder import (
    _extract_prop_pair,
    _finding_rule_id,
    _props_to_dict,
    _rewrite_finding_props,
)
from compliance_bundle.provenance import verify_bundle
from oscal_validator import validate_oscal_113
from schema_validator import validate_schema

REPO_ROOT = Path(__file__).resolve().parent.parent
_EXPECTED_DEFAULT_CSV_HEADER = (
    "REQ-NNN,spec_file,status,linked_controls,sarif_blockers,commit_sha,verdict"
)
_ALL_FW_CSV = "stig,asvs,iso27001,soc2,eu-cra,dora"


def _load_schema(name: str) -> dict[str, Any]:
    raw = (REPO_ROOT / "schemas" / name).read_text(encoding="utf-8")
    doc = parse_json_strict(raw, name)
    assert isinstance(doc, dict)
    return doc


def _assert_all_frameworks_on_mapping(rule_id: str) -> None:
    mapped = lookup_control(rule_id)
    for fw in EXTENDED_FRAMEWORKS:
        ids = mapped.ids_for_framework(fw)
        assert ids, f"{rule_id} missing mapping for {fw}"


def test_req_001_catalog_covers_all_extended_frameworks_and_zero_deps() -> None:
    """REQ-001: 100% non-empty ISO 27001, SOC 2, EU CRA, DORA mappings + pure stdlib."""
    pyproject = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert "dependencies = []" in pyproject

    controls = list_catalog_controls()
    assert len(controls) >= 45
    for ctrl in controls:
        assert all(ctrl.ids_for_framework(fw) for fw in ALL_FRAMEWORKS)
        assert ctrl.ids_for_framework("unknown") == ()

    for sample in ("SEC-09", "SEC-14", "QA-PG17-RLS", "SEC-CI-CUSTOM", "CVE-2026-1234", "CUSTOM-X"):
        _assert_all_frameworks_on_mapping(sample)


def test_req_002_parse_frameworks_canonical_and_fail_closed() -> None:
    """REQ-002: deterministic parsing, deduplication, `all`, and fail-closed errors."""
    assert parse_frameworks(None) == DEFAULT_FRAMEWORKS
    assert parse_frameworks("asvs, STIG , stig") == DEFAULT_FRAMEWORKS
    assert parse_frameworks("dora,iso27001,eu-cra,soc2") == (
        "iso27001",
        "soc2",
        "eu-cra",
        "dora",
    )
    assert parse_frameworks("ALL") == ALL_FRAMEWORKS
    assert parse_frameworks("stig,all") == ALL_FRAMEWORKS
    assert is_default_frameworks(DEFAULT_FRAMEWORKS) is True
    assert is_default_frameworks(ALL_FRAMEWORKS) is False
    assert is_default_frameworks(("stig",)) is False

    for bad in ("", "  ", "stig,", ",asvs", "nist-800-53", "stig,bogus"):
        with pytest.raises(ComplianceBundleError):
            parse_frameworks(bad)


def test_req_002_cli_rejects_unknown_framework_before_writing(tmp_path: Path) -> None:
    """REQ-002: CLI exits 1 fail-closed without creating output directory on bad --frameworks."""
    repo_dir = create_nominal_repo(tmp_path / "repo")
    out_dir = tmp_path / "should-not-exist"
    rc = main(
        [
            "build",
            "--repo",
            str(repo_dir),
            "--output",
            str(out_dir),
            "--frameworks",
            "stig,invalid-fw",
            "--json",
        ]
    )
    assert rc == 1
    assert not out_dir.exists()


def test_req_003_default_stig_asvs_preserves_v100_bit_for_bit_determinism(
    tmp_path: Path,
) -> None:
    """REQ-003: omitted --frameworks and explicit `--frameworks stig,asvs` match bit-for-bit."""
    repo_dir = create_nominal_repo(tmp_path / "repo")
    out_implicit = tmp_path / "implicit"
    out_explicit = tmp_path / "explicit"

    sum_implicit = build_bundle(
        BuildOptions(
            repo=repo_dir,
            output=out_implicit,
            timestamp=FIXED_TS,
            attestation_key=FAKE_ATTESTATION_KEY,
            signing_key=FAKE_SIGNING_KEY,
        )
    )
    sum_explicit = build_bundle(
        BuildOptions(
            repo=repo_dir,
            output=out_explicit,
            timestamp=FIXED_TS,
            attestation_key=FAKE_ATTESTATION_KEY,
            signing_key=FAKE_SIGNING_KEY,
            frameworks=parse_frameworks("stig,asvs"),
        )
    )
    assert "frameworks" not in sum_implicit
    assert "frameworks" not in sum_explicit

    for rel in (
        "oscal-assessment-results.json",
        "traceability-matrix.json",
        "traceability-matrix.csv",
        "EXECUTIVE_AUDIT_REPORT.md",
        "provenance.intoto.jsonl",
        "bundle-manifest.json",
    ):
        assert sha256_file(out_implicit / rel) == sha256_file(out_explicit / rel)

    matrix = json.loads((out_implicit / "traceability-matrix.json").read_text(encoding="utf-8"))
    assert "frameworks" not in matrix
    assert all("framework_controls" not in row for row in matrix["rows"])

    csv_text = (out_implicit / "traceability-matrix.csv").read_text(encoding="utf-8")
    assert csv_text.splitlines()[0] == _EXPECTED_DEFAULT_CSV_HEADER

    oscal_raw = (out_implicit / "oscal-assessment-results.json").read_text(encoding="utf-8")
    result0 = json.loads(oscal_raw)["assessment-results"]["results"][0]
    assert "props" not in result0
    for risk in result0.get("risks", []):
        prop_names = {p["name"] for p in risk["props"]}
        assert "eu-cra-control" not in prop_names
        assert "iso27001-control" not in prop_names


def _build_all_frameworks_bundle(
    tmp_path: Path, monkeypatch: Any, name: str = "out-all"
) -> tuple[Path, dict[str, Any]]:
    repo_dir = create_nominal_repo(tmp_path / f"repo-{name}")
    out_dir = tmp_path / name
    monkeypatch.setenv("QA11X_ATTESTATION_KEY", FAKE_ATTESTATION_KEY)
    monkeypatch.setenv("COMPLIANCE_SIGNING_KEY", FAKE_SIGNING_KEY)
    rc = main(
        [
            "build",
            "--repo",
            str(repo_dir),
            "--output",
            str(out_dir),
            "--timestamp",
            FIXED_TS,
            "--frameworks",
            "all",
            "--archive",
            "--json",
        ]
    )
    assert rc == 0
    assert verify_bundle(out_dir, signing_key=FAKE_SIGNING_KEY, require_signature=True).valid
    oscal_doc = parse_json_strict(
        (out_dir / "oscal-assessment-results.json").read_text(encoding="utf-8"),
        "oscal-assessment-results.json",
    )
    assert isinstance(oscal_doc, dict)
    return out_dir, oscal_doc


def test_req_004_multi_framework_oscal_traceability_and_report(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """REQ-004: extended OSCAL props, schema-valid traceability JSON/CSV, and EN report."""
    out_all, oscal_doc = _build_all_frameworks_bundle(tmp_path, monkeypatch)
    assert validate_oscal_113(oscal_doc) == []
    result0 = oscal_doc["assessment-results"]["results"][0]
    fw_prop = {"name": "compliance-frameworks", "value": _ALL_FW_CSV}
    assert result0["props"] == [fw_prop]
    assert all(fw_prop in obs["props"] for obs in result0["observations"])
    expected_fw_props = set(FRAMEWORK_PROP_NAMES.values())
    assert all(
        expected_fw_props.issubset({p["name"] for p in finding["props"]})
        for finding in result0["findings"]
    )

    matrix = parse_json_strict(
        (out_all / "traceability-matrix.json").read_text(encoding="utf-8"),
        "traceability-matrix.json",
    )
    assert validate_schema(matrix, _load_schema("traceability-matrix.v1.schema.json")) == []
    assert matrix["frameworks"] == list(ALL_FRAMEWORKS)
    for row in matrix["rows"]:
        fc = row["framework_controls"]
        assert set(fc.keys()) == set(ALL_FRAMEWORKS)
        assert all(fc[fw] for fw in EXTENDED_FRAMEWORKS)

    csv_lines = (out_all / "traceability-matrix.csv").read_text(encoding="utf-8").splitlines()
    assert csv_lines[0].endswith(
        ",stig_controls,asvs_controls,iso27001_controls,soc2_controls,eu_cra_controls,dora_controls"
    )
    assert len(csv_lines) == 1 + len(matrix["rows"])

    report_en = (out_all / "EXECUTIVE_AUDIT_REPORT.md").read_text(encoding="utf-8")
    assert "Multi-Framework Compliance Coverage" in report_en
    assert "ISO/IEC 27001:2022" in report_en
    assert "EU CRA" in report_en


def test_req_005_vex_cross_framework_linkage_and_spanish_subset(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """REQ-005: OpenVEX risks link to EU-CRA & ISO27001 only when those frameworks are enabled."""
    _, oscal_doc = _build_all_frameworks_bundle(tmp_path, monkeypatch, name="vex-all")
    risks = oscal_doc["assessment-results"]["results"][0]["risks"]
    assert risks
    for risk in risks:
        props = risk["props"]
        assert {"name": "iso27001-control", "value": "ISO27001:A.8.8"} in props
        assert {"name": "eu-cra-control", "value": "EU-CRA:Annex-I.2"} in props
        assert {"name": "eu-cra-control", "value": "EU-CRA:Art.14"} in props

    repo_es = create_nominal_repo(tmp_path / "repo-es")
    out_es = tmp_path / "out-es"
    rc_es = main(
        [
            "build",
            "--repo",
            str(repo_es),
            "--output",
            str(out_es),
            "--lang",
            "es",
            "--timestamp",
            FIXED_TS,
            "--frameworks",
            "soc2,dora",
        ]
    )
    assert rc_es == 0
    report_es = (out_es / "EXECUTIVE_AUDIT_REPORT.md").read_text(encoding="utf-8")
    assert "Cobertura Multi-Framework de Cumplimiento" in report_es
    assert "EU DORA" in report_es
    oscal_es = json.loads((out_es / "oscal-assessment-results.json").read_text(encoding="utf-8"))
    for risk in oscal_es["assessment-results"]["results"][0]["risks"]:
        names = {p["name"] for p in risk["props"]}
        assert "eu-cra-control" not in names
        assert "iso27001-control" not in names


def test_req_006_deterministic_multi_framework_double_build(tmp_path: Path) -> None:
    """REQ-006: --frameworks all produces bit-for-bit identical bundles & archives."""
    repo_dir = create_nominal_repo(tmp_path / "repo")
    out_a = tmp_path / "a"
    out_b = tmp_path / "b"
    arc_a = tmp_path / "a.tar.gz"
    arc_b = tmp_path / "b.tar.gz"
    fws = parse_frameworks("all")
    sum_a = build_bundle(
        BuildOptions(
            repo=repo_dir,
            output=out_a,
            timestamp=FIXED_TS,
            archive_path=arc_a,
            frameworks=fws,
        )
    )
    sum_b = build_bundle(
        BuildOptions(
            repo=repo_dir,
            output=out_b,
            timestamp=FIXED_TS,
            archive_path=arc_b,
            frameworks=fws,
        )
    )
    assert sum_a["frameworks"] == list(ALL_FRAMEWORKS)
    assert sum_a["manifest_sha256"] == sum_b["manifest_sha256"]
    assert sha256_file(arc_a) == sha256_file(arc_b)


def test_req_004_oscal_prop_helpers_handle_malformed_and_suppressed_entries() -> None:
    """REQ-004: defensive prop rewriting preserves suppressed flag and handles malformed inputs."""
    assert _extract_prop_pair("not-a-dict") is None
    assert _extract_prop_pair({"name": "only-name"}) is None
    assert _extract_prop_pair({"name": "k", "value": "v"}) == ("k", "v")
    assert _props_to_dict("not-a-list") == {}
    assert _props_to_dict(["skip", {"name": "a", "value": "1"}]) == {"a": "1"}
    assert _finding_rule_id({}) == "UNKNOWN"
    assert _finding_rule_id({"target": {"target-id": "SEC-09"}}) == "SEC-09"

    finding: dict[str, Any] = {
        "target": {"target-id": "SEC-09"},
        "props": [
            {"name": "severity", "value": "MEDIUM"},
            {"name": "evidence-source", "value": "scan.sarif"},
            {"name": "suppressed", "value": "true"},
        ],
    }
    _rewrite_finding_props(finding, ("iso27001", "eu-cra"))
    props = finding["props"]
    assert {"name": "suppressed", "value": "true"} in props
    assert {"name": "iso27001-control", "value": "ISO27001:A.8.8,ISO27001:A.5.21"} in props
    assert {"name": "eu-cra-control", "value": "EU-CRA:Annex-I.2,EU-CRA:Art.14"} in props
