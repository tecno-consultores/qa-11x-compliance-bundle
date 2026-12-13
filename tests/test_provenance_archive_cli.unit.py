# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""Unit tests for `provenance.py`, `archive.py`, and `cli.py` incl. binary reproducibility."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from bundle_fixtures import (
    FAKE_ATTESTATION_KEY,
    FAKE_SIGNING_KEY,
    FIXED_TS,
    create_nominal_repo,
)
from compliance_bundle._security import ComplianceBundleError, sha256_file
from compliance_bundle.archive import create_deterministic_archive
from compliance_bundle.cli import BuildOptions, build_bundle, inspect_bundle, main
from compliance_bundle.provenance import (
    IN_TOTO_STATEMENT_TYPE,
    MANIFEST_FILENAME,
    PROVENANCE_FILENAME,
    SLSA_PROVENANCE_TYPE,
    verify_bundle,
)


def test_binary_reproducibility_across_two_runs(tmp_path: Path) -> None:
    repo = create_nominal_repo(tmp_path / "repo")
    out_a = tmp_path / "out_a"
    out_b = tmp_path / "out_b"
    arc_a = tmp_path / "bundle_a.tar.gz"
    arc_b = tmp_path / "bundle_b.tar.gz"

    sum_a = build_bundle(
        BuildOptions(
            repo=repo,
            output=out_a,
            lang="en",
            timestamp=FIXED_TS,
            archive_path=arc_a,
            attestation_key=FAKE_ATTESTATION_KEY,
            signing_key=FAKE_SIGNING_KEY,
        )
    )
    sum_b = build_bundle(
        BuildOptions(
            repo=repo,
            output=out_b,
            lang="en",
            timestamp=FIXED_TS,
            archive_path=arc_b,
            attestation_key=FAKE_ATTESTATION_KEY,
            signing_key=FAKE_SIGNING_KEY,
        )
    )
    assert sha256_file(out_a / "oscal-assessment-results.json") == sha256_file(
        out_b / "oscal-assessment-results.json"
    )
    assert sha256_file(out_a / MANIFEST_FILENAME) == sha256_file(out_b / MANIFEST_FILENAME)
    assert sha256_file(out_a / PROVENANCE_FILENAME) == sha256_file(out_b / PROVENANCE_FILENAME)
    assert sum_a["archive_sha256"] == sum_b["archive_sha256"]
    assert sha256_file(arc_a) == sha256_file(arc_b)

    prov = json.loads((out_a / PROVENANCE_FILENAME).read_text(encoding="utf-8"))
    assert prov["_type"] == IN_TOTO_STATEMENT_TYPE
    assert prov["predicateType"] == SLSA_PROVENANCE_TYPE


def test_verify_bundle_detects_one_byte_tamper_missing_extra_and_hmac(tmp_path: Path) -> None:
    repo = create_nominal_repo(tmp_path / "repo")
    bundle = tmp_path / "bundle"
    build_bundle(
        BuildOptions(
            repo=repo,
            output=bundle,
            timestamp=FIXED_TS,
            attestation_key=FAKE_ATTESTATION_KEY,
            signing_key=FAKE_SIGNING_KEY,
        )
    )
    ok = verify_bundle(bundle, signing_key=FAKE_SIGNING_KEY, require_signature=True)
    assert ok.valid is True
    assert ok.hmac_status == "verified"

    wrong_key = verify_bundle(bundle, signing_key="fake-wrong-signing-key-9999")
    assert wrong_key.valid is False
    assert any("hmac_sha256" in err for err in wrong_key.errors)

    unverified_no_key = verify_bundle(bundle, signing_key=None, require_signature=False)
    assert unverified_no_key.valid is True
    assert unverified_no_key.hmac_status == "present_unverified"

    missing_key_req = verify_bundle(bundle, signing_key=None, require_signature=True)
    assert missing_key_req.valid is False

    # 1-byte tamper
    report_path = bundle / "EXECUTIVE_AUDIT_REPORT.md"
    original_bytes = report_path.read_bytes()
    tampered = bytes([original_bytes[0] ^ 0x01]) + original_bytes[1:]
    report_path.write_bytes(tampered)
    bad_tamper = verify_bundle(bundle, signing_key=FAKE_SIGNING_KEY)
    assert bad_tamper.valid is False
    assert any("SHA-256 mismatch" in err for err in bad_tamper.errors)
    report_path.write_bytes(original_bytes)

    # Unexpected file
    extra = bundle / "rogue.txt"
    extra.write_text("unexpected\n", encoding="utf-8")
    bad_extra = verify_bundle(bundle, signing_key=FAKE_SIGNING_KEY)
    assert bad_extra.valid is False
    assert any("Unexpected file" in err for err in bad_extra.errors)
    extra.unlink()

    # Missing file
    (bundle / "traceability-matrix.csv").unlink()
    bad_missing = verify_bundle(bundle, signing_key=FAKE_SIGNING_KEY)
    assert bad_missing.valid is False
    assert any("Missing artifact" in err for err in bad_missing.errors)


def test_verify_bundle_rejects_corrupt_manifest_and_provenance(tmp_path: Path) -> None:
    assert verify_bundle(tmp_path / "nope").valid is False

    bad_dir = tmp_path / "bad"
    bad_dir.mkdir()
    (bad_dir / MANIFEST_FILENAME).write_text("[]\n", encoding="utf-8")
    assert verify_bundle(bad_dir).valid is False

    repo = create_nominal_repo(tmp_path / "repo2")
    bundle = tmp_path / "bundle2"
    build_bundle(
        BuildOptions(
            repo=repo,
            output=bundle,
            timestamp=FIXED_TS,
            attestation_key=FAKE_ATTESTATION_KEY,
        )
    )
    assert verify_bundle(bundle, signing_key=FAKE_SIGNING_KEY).valid is False

    prov_path = bundle / PROVENANCE_FILENAME
    prov_doc = json.loads(prov_path.read_text(encoding="utf-8"))
    prov_doc["_type"] = "https://invalid.example/v0"
    prov_doc["predicateType"] = "https://invalid.example/pred"
    prov_doc["subject"][0]["digest"]["sha256"] = "0" * 64
    prov_path.write_text(json.dumps(prov_doc) + "\n", encoding="utf-8")
    res = verify_bundle(bundle)
    assert res.valid is False
    assert any("invalid _type" in err for err in res.errors)
    assert any("invalid predicateType" in err for err in res.errors)
    assert any("Provenance subject digest mismatch" in err for err in res.errors)

    # Non-dict provenance, empty subjects, malformed manifest entries, tampered manifest_sha256
    prov_path.write_text("[]\n", encoding="utf-8")
    assert any("JSON object" in err for err in verify_bundle(bundle).errors)

    prov_path.write_text("{broken\n", encoding="utf-8")
    assert any("Invalid provenance.intoto.jsonl" in err for err in verify_bundle(bundle).errors)

    manifest_path = bundle / MANIFEST_FILENAME
    manifest_doc = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest_doc["manifest_sha256"] = "0" * 64
    manifest_doc["files"] = ["not-a-dict", {"path": "../escape.txt", "sha256": "0" * 64}]
    manifest_path.write_text(json.dumps(manifest_doc) + "\n", encoding="utf-8")
    bad_manifest = verify_bundle(bundle)
    assert bad_manifest.valid is False
    assert any("manifest_sha256 mismatch" in err for err in bad_manifest.errors)
    assert any("Malformed file entry" in err for err in bad_manifest.errors)
    assert any("SEC-PATH-01" in err for err in bad_manifest.errors)
    assert any("missing from bundle-manifest.json" in err for err in bad_manifest.errors)

    manifest_doc["files"] = []
    manifest_path.write_text(json.dumps(manifest_doc) + "\n", encoding="utf-8")
    assert any("no file entries" in err for err in verify_bundle(bundle).errors)

    outside = tmp_path / "outside.txt"
    outside.write_text("secret\n", encoding="utf-8")
    (bundle / "escape_link.txt").symlink_to(outside)
    manifest_doc["files"] = [
        {"path": "EXECUTIVE_AUDIT_REPORT.md", "sha256": "0" * 64, "size_bytes": 1}
    ]
    manifest_path.write_text(json.dumps(manifest_doc) + "\n", encoding="utf-8")
    assert any("SEC-PATH-01" in err for err in verify_bundle(bundle).errors)
    assert any("Size mismatch" in err for err in verify_bundle(bundle).errors)


def test_archive_rejects_missing_dir_or_inside_destination(tmp_path: Path) -> None:
    with pytest.raises(ComplianceBundleError, match="does not exist"):
        create_deterministic_archive(tmp_path / "missing", tmp_path / "out.tar.gz")

    bundle = tmp_path / "bundle"
    bundle.mkdir()
    (bundle / "a.txt").write_text("ok\n", encoding="utf-8")
    with pytest.raises(ComplianceBundleError, match="outside the bundle"):
        create_deterministic_archive(bundle, bundle / "inside.tar.gz")


def test_cli_build_verify_inspect_and_error_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main([]) == 0
    assert "compliance-bundle" in capsys.readouterr().out

    repo = create_nominal_repo(tmp_path / "cli-repo")
    out_dir = tmp_path / "cli-out"
    monkeypatch.setenv("QA11X_ATTESTATION_KEY", FAKE_ATTESTATION_KEY)
    monkeypatch.setenv("COMPLIANCE_SIGNING_KEY", FAKE_SIGNING_KEY)

    rc = main(
        [
            "build",
            "--repo",
            str(repo),
            "--output",
            str(out_dir),
            "--lang",
            "es",
            "--timestamp",
            FIXED_TS,
            "--archive",
            "--json",
        ]
    )
    assert rc == 0
    built = json.loads(capsys.readouterr().out)
    assert built["verdict"] == "PASS"
    assert built["signed"] is True
    assert Path(built["archive_path"]).is_file()

    assert main(["verify", "--bundle", str(out_dir), "--require-signature", "--json"]) == 0
    verified = json.loads(capsys.readouterr().out)
    assert verified["valid"] is True

    assert main(["inspect", "--bundle", str(out_dir)]) == 0
    inspected_text = capsys.readouterr().out
    assert "oscal_version: 1.1.2" in inspected_text

    inspected_dict = inspect_bundle(out_dir)
    assert inspected_dict["requirements_count"] == 2

    # Tamper 1 byte -> CLI verify exits 1
    oscal_path = out_dir / "oscal-assessment-results.json"
    oscal_path.write_text(oscal_path.read_text(encoding="utf-8") + " ", encoding="utf-8")
    assert main(["verify", "--bundle", str(out_dir), "--json"]) == 1
    assert json.loads(capsys.readouterr().out)["valid"] is False

    # Missing repo / bundle errors
    bad_build_args = ["build", "--repo", str(tmp_path / "nope"), "--output", str(out_dir), "--json"]
    assert main(bad_build_args) == 1
    assert json.loads(capsys.readouterr().out)["status"] == "ERROR"
    assert main(["inspect", "--bundle", str(tmp_path / "nope")]) == 1
    assert "ERROR:" in capsys.readouterr().err
