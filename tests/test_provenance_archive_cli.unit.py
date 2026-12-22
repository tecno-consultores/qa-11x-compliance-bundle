# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""Unit tests for `provenance.py`, `archive.py`, `cli.py`, and `.tar.gz` verification (REQ-004)."""

from __future__ import annotations

import io
import json
import stat
import tarfile
from pathlib import Path
from typing import Any

import pytest

from bundle_fixtures import (
    FAKE_ATTESTATION_KEY,
    FAKE_SIGNING_KEY,
    FIXED_TS,
    create_nominal_repo,
)
from compliance_bundle import __version__, _verify_archive
from compliance_bundle._security import ComplianceBundleError, parse_json_strict, sha256_file
from compliance_bundle.archive import create_deterministic_archive
from compliance_bundle.cli import BuildOptions, build_bundle, inspect_bundle, main
from compliance_bundle.collectors import collect_all_evidence
from compliance_bundle.provenance import (
    BUILD_TYPE,
    BUILDER_ID,
    IN_TOTO_STATEMENT_TYPE,
    MANIFEST_FILENAME,
    POLICY_URI,
    PROVENANCE_FILENAME,
    SLSA_PROVENANCE_TYPE,
    SLSA_VSA_TYPE,
    BundleFileEntry,
    ManifestContext,
    build_bundle_manifest,
    build_in_toto_statement,
    build_slsa_vsa_statement,
    render_in_toto_jsonl,
    verify_bundle,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def _write_evil_tar_gz(target: Path, entries: list[tuple[str, bytes, bytes]]) -> Path:
    with tarfile.open(target, mode="w:gz") as tar:
        for name, data, kind in entries:
            info = tarfile.TarInfo(name=name)
            info.type = kind
            if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE):
                info.linkname = "/etc/passwd"
                tar.addfile(info)
            elif kind in (tarfile.DIRTYPE, tarfile.FIFOTYPE):
                tar.addfile(info)
            else:
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
    return target


def test_req_004_binary_reproducibility_slsa_vsa_and_direct_archive_verify(
    tmp_path: Path,
) -> None:
    # REQ-004: 2-record SLSA provenance + VSA, ci_gate resolvedDependencies, direct .tar.gz verify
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

    lines = (out_a / PROVENANCE_FILENAME).read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    prov = json.loads(lines[0])
    vsa = json.loads(lines[1])
    assert prov["_type"] == IN_TOTO_STATEMENT_TYPE
    assert prov["predicateType"] == SLSA_PROVENANCE_TYPE
    dep_uris = {d["uri"] for d in prov["predicate"]["buildDefinition"]["resolvedDependencies"]}
    assert "repo://.agents/artifacts/ci_gate_result.json" in dep_uris
    assert vsa["_type"] == IN_TOTO_STATEMENT_TYPE
    assert vsa["predicateType"] == SLSA_VSA_TYPE
    assert vsa["predicate"]["verificationResult"] == "PASSED"
    assert vsa["predicate"]["verifiedLevels"] == ["QA_11X_VERIFIED"]
    assert vsa["predicate"]["slsaVersion"] == "1.1"
    assert vsa["predicate"]["verifier"] == {
        "id": BUILDER_ID,
        "version": {"qa-11x-compliance-bundle": __version__},
    }
    assert vsa["predicate"]["policy"] == {"uri": POLICY_URI}
    assert vsa["predicate"]["timeVerified"] == FIXED_TS
    assert prov["predicate"]["buildDefinition"]["buildType"] == BUILD_TYPE
    assert prov["predicate"]["buildDefinition"]["externalParameters"] == {
        "repository": "repo",
        "commitSha": sum_a["commit_sha"],
        "lang": "en",
    }
    assert prov["predicate"]["runDetails"]["builder"] == {
        "id": BUILDER_ID,
        "version": {"qa-11x-compliance-bundle": __version__},
    }
    assert prov["predicate"]["runDetails"]["metadata"]["startedOn"] == FIXED_TS
    assert prov["predicate"]["runDetails"]["metadata"]["finishedOn"] == FIXED_TS

    # Verify deterministic gzip mtime=0 & PAX tarinfo normalization
    assert arc_a.read_bytes()[4:8] == b"\x00\x00\x00\x00"
    assert (arc_a.stat().st_mode & 0o777) == 0o644
    with tarfile.open(arc_a, mode="r:gz") as tar:
        members = tar.getmembers()
        names = [m.name for m in members]
        assert names == sorted(names)
        assert len(names) == 6
        first = members[0]
        assert (first.mtime, first.uid, first.gid, first.uname, first.gname) == (0, 0, 0, "", "")
        assert first.mode == 0o644
        assert first.type == tarfile.REGTYPE

    arc_ok = verify_bundle(arc_a, signing_key=FAKE_SIGNING_KEY, require_signature=True)
    assert arc_ok.to_dict() == {
        "valid": True,
        "errors": [],
        "checked_files": 5,
        "hmac_status": "verified",
        "verdict": "PASS",
        "repository": "repo",
        "commit_sha": sum_a["commit_sha"],
    }


def test_provenance_vsa_blocked_jsonl_and_manifest_exact_contracts(tmp_path: Path) -> None:
    repo = create_nominal_repo(tmp_path / "prov-unit")
    ev = collect_all_evidence(repo, attestation_key=FAKE_ATTESTATION_KEY)
    entries = (
        BundleFileEntry("z.json", "a" * 64, 10),
        BundleFileEntry("a.json", "b" * 64, 5),
    )
    stmt = build_in_toto_statement(ev, entries, FIXED_TS, "es")
    assert [s["name"] for s in stmt["subject"]] == ["a.json", "z.json"]
    vsa_fail = build_slsa_vsa_statement(ev, entries, FIXED_TS, "BLOCKED")
    assert vsa_fail["predicate"]["verificationResult"] == "FAILED"
    assert vsa_fail["predicate"]["verifiedLevels"] == []
    assert vsa_fail["predicate"]["resourceUri"] == f"repo://prov-unit@{ev.commit_sha}"
    assert render_in_toto_jsonl({"b": 1, "a": "é"}, {"z": 2}) == '{"a":"é","b":1}\n{"z":2}\n'

    man = build_bundle_manifest(
        ManifestContext("prov-unit", ev.commit_sha, FIXED_TS, "PASS"),
        entries,
        signing_key=FAKE_SIGNING_KEY,
    )
    assert man["schema_version"] == 1
    assert man["bundle_version"] == __version__
    assert [f["path"] for f in man["files"]] == ["a.json", "z.json"]
    assert len(man["manifest_sha256"]) == 64
    assert len(man["hmac_sha256"]) == 64


def test_req_004_verify_bundle_rejects_evil_tar_archives_and_missing_subject(
    tmp_path: Path,
) -> None:
    # REQ-004: reject traversal, absolute, symlink, duplicate tar members & missing subject
    traversal_arc = _write_evil_tar_gz(
        tmp_path / "traversal.tar.gz", [("../escape.txt", b"boom", tarfile.REGTYPE)]
    )
    res_trav = verify_bundle(traversal_arc)
    assert res_trav.to_dict()["valid"] is False
    assert res_trav.to_dict()["hmac_status"] == "error"
    assert "Path traversal tar member rejected" in "\n".join(res_trav.errors)

    abs_arc = _write_evil_tar_gz(
        tmp_path / "abs.tar.gz", [("/etc/passwd", b"boom", tarfile.REGTYPE)]
    )
    assert "Absolute tar member rejected" in "\n".join(verify_bundle(abs_arc).errors)

    sym_arc = _write_evil_tar_gz(tmp_path / "sym.tar.gz", [("evil-link", b"", tarfile.SYMTYPE)])
    assert "Non-regular tar member rejected" in "\n".join(verify_bundle(sym_arc).errors)

    lnk_arc = _write_evil_tar_gz(tmp_path / "lnk.tar.gz", [("hard-link", b"", tarfile.LNKTYPE)])
    assert "Non-regular tar member rejected" in "\n".join(verify_bundle(lnk_arc).errors)

    fifo_arc = _write_evil_tar_gz(tmp_path / "fifo.tar.gz", [("pipe", b"", tarfile.FIFOTYPE)])
    assert "Non-regular tar member rejected" in "\n".join(verify_bundle(fifo_arc).errors)

    backslash_arc = _write_evil_tar_gz(
        tmp_path / "bs.tar.gz", [("dir\\file.txt", b"x", tarfile.REGTYPE)]
    )
    assert "Unsafe tar member name" in "\n".join(verify_bundle(backslash_arc).errors)

    drive_arc = _write_evil_tar_gz(
        tmp_path / "drv.tar.gz", [("C:/evil.txt", b"x", tarfile.REGTYPE)]
    )
    assert "Absolute tar member rejected" in "\n".join(verify_bundle(drive_arc).errors)

    empty_name_arc = _write_evil_tar_gz(tmp_path / "dot.tar.gz", [(".", b"", tarfile.DIRTYPE)])
    assert "Empty tar member path rejected" in "\n".join(verify_bundle(empty_name_arc).errors)

    dir_arc = _write_evil_tar_gz(tmp_path / "dir.tar.gz", [("subdir", b"", tarfile.DIRTYPE)])
    assert "Failed to read" in "\n".join(verify_bundle(dir_arc).errors)

    dup_arc = _write_evil_tar_gz(
        tmp_path / "dup.tar.gz",
        [("a.txt", b"1", tarfile.REGTYPE), ("a.txt", b"2", tarfile.REGTYPE)],
    )
    assert "Duplicate tar member rejected" in "\n".join(verify_bundle(dup_arc).errors)

    corrupt_arc = tmp_path / "corrupt.tar.gz"
    corrupt_arc.write_bytes(b"not-a-gzip-stream")
    assert "Invalid bundle archive" in "\n".join(verify_bundle(corrupt_arc).errors)

    # Missing subject mutant in provenance.intoto.jsonl
    repo = create_nominal_repo(tmp_path / "repo-sub")
    bundle = tmp_path / "bundle-sub"
    build_bundle(
        BuildOptions(
            repo=repo,
            output=bundle,
            timestamp=FIXED_TS,
            attestation_key=FAKE_ATTESTATION_KEY,
        )
    )
    prov_path = bundle / PROVENANCE_FILENAME
    prov_records = [json.loads(ln) for ln in prov_path.read_text(encoding="utf-8").splitlines()]
    prov_records[0]["subject"] = prov_records[0]["subject"][:-1]
    prov_path.write_text(
        "\n".join(json.dumps(rec, sort_keys=True) for rec in prov_records) + "\n",
        encoding="utf-8",
    )
    missing_subj = verify_bundle(bundle)
    assert missing_subj.valid is False
    assert "missing required subject" in "\n".join(missing_subj.errors)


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
    assert wrong_key.hmac_status == "invalid"
    assert "hmac_sha256 verification failed" in "\n".join(wrong_key.errors)

    unverified_no_key = verify_bundle(bundle, signing_key=None, require_signature=False)
    assert unverified_no_key.valid is True
    assert unverified_no_key.hmac_status == "present_unverified"

    missing_req = verify_bundle(bundle, signing_key=None, require_signature=True)
    assert missing_req.valid is False
    assert missing_req.hmac_status == "missing"
    assert "COMPLIANCE_SIGNING_KEY is not set" in "\n".join(missing_req.errors)

    report_path = bundle / "EXECUTIVE_AUDIT_REPORT.md"
    original_bytes = report_path.read_bytes()
    report_path.write_bytes(bytes([original_bytes[0] ^ 0x01]) + original_bytes[1:])
    bad_tamper = verify_bundle(bundle, signing_key=FAKE_SIGNING_KEY)
    assert bad_tamper.valid is False
    assert "SHA-256 mismatch" in "\n".join(bad_tamper.errors)
    report_path.write_bytes(original_bytes)

    extra = bundle / "rogue.txt"
    extra.write_text("unexpected\n", encoding="utf-8")
    assert "Unexpected file" in "\n".join(verify_bundle(bundle, FAKE_SIGNING_KEY).errors)
    extra.unlink()

    (bundle / "traceability-matrix.csv").unlink()
    assert "Missing artifact" in "\n".join(verify_bundle(bundle, FAKE_SIGNING_KEY).errors)


def test_verify_bundle_rejects_corrupt_manifest_provenance_and_privacy_leak(
    tmp_path: Path,
) -> None:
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
    res_missing_hmac = verify_bundle(bundle, signing_key=FAKE_SIGNING_KEY)
    assert res_missing_hmac.valid is False
    assert res_missing_hmac.hmac_status == "missing"
    assert "missing hmac_sha256" in "\n".join(res_missing_hmac.errors)
    res_unsigned = verify_bundle(bundle, signing_key=None)
    assert res_unsigned.valid is True
    assert res_unsigned.hmac_status == "unsigned"

    prov_path = bundle / PROVENANCE_FILENAME
    prov_doc = json.loads(prov_path.read_text(encoding="utf-8").splitlines()[0])
    prov_doc["_type"] = "https://invalid.example/v0"
    prov_doc["predicateType"] = "https://invalid.example/pred"
    prov_doc["subject"][0]["digest"]["sha256"] = "0" * 64
    prov_path.write_text(json.dumps(prov_doc) + "\n", encoding="utf-8")
    res = verify_bundle(bundle)
    res_errs = "\n".join(res.errors)
    assert res.valid is False
    assert "invalid _type" in res_errs
    assert "invalid predicateType" in res_errs
    assert "Provenance subject digest mismatch" in res_errs

    prov_path.write_text("[]\n", encoding="utf-8")
    assert "JSON object" in "\n".join(verify_bundle(bundle).errors)

    prov_path.write_text("{broken\n", encoding="utf-8")
    assert "Invalid provenance.intoto.jsonl" in "\n".join(verify_bundle(bundle).errors)

    # Privacy leak check: unredacted npm_ token injected into report fails verify_bundle
    (bundle / "EXECUTIVE_AUDIT_REPORT.md").write_text(
        "npm_LeakedSecretToken9999\n", encoding="utf-8"
    )
    assert "SEC-06" in "\n".join(verify_bundle(bundle).errors)

    manifest_path = bundle / MANIFEST_FILENAME
    manifest_doc = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest_doc["schema_version"] = 99
    manifest_doc["manifest_sha256"] = "0" * 64
    manifest_doc["files"] = ["not-a-dict", {"path": "../escape.txt", "sha256": "0" * 64}]
    manifest_path.write_text(json.dumps(manifest_doc) + "\n", encoding="utf-8")
    bad_errs = "\n".join(verify_bundle(bundle).errors)
    assert "schema_version" in bad_errs
    assert "manifest_sha256 mismatch" in bad_errs
    assert "Malformed file entry" in bad_errs
    assert "SEC-PATH-01" in bad_errs
    assert "missing from bundle-manifest.json" in bad_errs


def _validate_deb_payload_entry(entry: dict[str, Any]) -> str:
    src_rel = str(entry["source"])
    dest = str(entry["destination"])
    mode = str(entry["mode"])
    assert not src_rel.startswith("/")
    assert ".." not in Path(src_rel).parts
    assert dest.startswith("/")
    assert mode in {"0755", "0644"}
    raw_path = REPO_ROOT / src_rel
    assert not raw_path.is_symlink()
    src_path = raw_path.resolve()
    assert src_path.is_relative_to(REPO_ROOT.resolve())
    assert src_path.is_file()
    assert bool(src_path.stat().st_mode & stat.S_IXUSR) == (mode == "0755")
    return src_rel


def test_archive_rejects_missing_dir_or_inside_destination_and_deb_control(tmp_path: Path) -> None:
    # REQ-007: validate Launchpad manual deb payload manifest alongside archive bounds
    with pytest.raises(ComplianceBundleError, match="does not exist"):
        create_deterministic_archive(tmp_path / "missing", tmp_path / "out.tar.gz")

    bundle = tmp_path / "bundle"
    bundle.mkdir()
    (bundle / "a.txt").write_text("ok\n", encoding="utf-8")
    with pytest.raises(ComplianceBundleError, match="outside the bundle"):
        create_deterministic_archive(bundle, bundle / "inside.tar.gz")

    assert not (REPO_ROOT / "packaging/deb").exists()
    manifest_path = REPO_ROOT / "packaging/deb-payloads/qa-11x-compliance-bundle/MANIFEST.json"
    manifest = parse_json_strict(manifest_path.read_text(encoding="utf-8"), manifest_path.name)
    assert isinstance(manifest, dict)
    assert manifest["policy"] == "manual-launchpad-ppa-only"
    assert manifest["package"] == "qa-11x-compliance-bundle"
    assert manifest["architecture"] == "all"
    assert "docker.io | docker-ce-cli" in manifest["recommends"]
    assert isinstance(manifest["depends"], list)
    assert isinstance(manifest["conflicts"], list)
    declared = {_validate_deb_payload_entry(entry) for entry in manifest["files"]}
    assert "scripts/compliance-bundle.sh" in declared
    assert "LICENSE" in declared
    assert manifest["symlinks"] == [
        {
            "link": "/usr/bin/qa-11x-compliance-bundle",
            "target": "/usr/share/qa-11x-compliance-bundle/scripts/compliance-bundle.sh",
        }
    ]
    assert (
        manifest["files"][0]["destination"]
        == "/usr/share/qa-11x-compliance-bundle/scripts/compliance-bundle.sh"
    )
    py_sources = {
        p.relative_to(REPO_ROOT).as_posix()
        for p in (REPO_ROOT / "src/compliance_bundle").glob("*.py")
    }
    schema_sources = {
        p.relative_to(REPO_ROOT).as_posix() for p in (REPO_ROOT / "schemas").glob("*.json")
    }
    assert py_sources.issubset(declared)
    assert schema_sources.issubset(declared)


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
    archive_file = Path(built["archive_path"])
    assert archive_file.is_file()

    assert main(["verify", "--bundle", str(out_dir), "--require-signature", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["valid"] is True

    assert main(["verify", "--bundle", str(archive_file), "--require-signature", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["valid"] is True

    assert main(["inspect", "--bundle", str(out_dir)]) == 0
    inspected_text = capsys.readouterr().out
    assert "oscal_version: 1.1.3" in inspected_text

    inspected_dict = inspect_bundle(out_dir)
    assert inspected_dict["requirements_count"] == 2
    assert inspected_dict["risks_count"] == 2
    assert inspected_dict["back_matter_resources_count"] >= 7
    assert inspected_dict["provenance_types"] == [SLSA_PROVENANCE_TYPE, SLSA_VSA_TYPE]

    oscal_path = out_dir / "oscal-assessment-results.json"
    oscal_path.write_text(oscal_path.read_text(encoding="utf-8") + " ", encoding="utf-8")
    assert main(["verify", "--bundle", str(out_dir), "--json"]) == 1
    assert json.loads(capsys.readouterr().out)["valid"] is False

    bad_build_args = ["build", "--repo", str(tmp_path / "nope"), "--output", str(out_dir), "--json"]
    assert main(bad_build_args) == 1
    assert json.loads(capsys.readouterr().out)["status"] == "ERROR"
    assert main(["inspect", "--bundle", str(tmp_path / "nope")]) == 1
    assert "ERROR:" in capsys.readouterr().err


def test_verify_bundle_covers_archive_limits_and_provenance_edge_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # REQ-004: cover archive limits, empty/VSA-only/duplicate-subject provenance, OSCAL snippet
    repo = create_nominal_repo(tmp_path / "edge-repo")
    bundle = tmp_path / "edge-bundle"
    arc = tmp_path / "edge.tar.gz"
    build_bundle(
        BuildOptions(
            repo=repo,
            output=bundle,
            timestamp=FIXED_TS,
            archive_path=arc,
            attestation_key=FAKE_ATTESTATION_KEY,
        )
    )

    monkeypatch.setattr(_verify_archive, "MAX_ARCHIVE_MEMBERS", 1)
    assert "member count" in "\n".join(verify_bundle(arc).errors)
    monkeypatch.setattr(_verify_archive, "MAX_ARCHIVE_MEMBERS", 256)
    monkeypatch.setattr(_verify_archive, "MAX_ARCHIVE_BYTES", 10)
    assert "uncompressed size" in "\n".join(verify_bundle(arc).errors)
    monkeypatch.setattr(_verify_archive, "MAX_ARCHIVE_BYTES", 64 * 1024 * 1024)

    prov_path = bundle / PROVENANCE_FILENAME
    orig_prov = prov_path.read_text(encoding="utf-8")
    prov_lines = orig_prov.splitlines()

    prov_path.write_text("\n", encoding="utf-8")
    assert "empty" in "\n".join(verify_bundle(bundle).errors)

    prov_path.write_text(prov_lines[1] + "\n", encoding="utf-8")
    assert "missing SLSA provenance v1" in "\n".join(verify_bundle(bundle).errors)

    dup_doc = json.loads(prov_lines[0])
    dup_doc["subject"].append(dup_doc["subject"][0])
    dup_doc["subject"].append("bad-subject")
    prov_path.write_text(json.dumps(dup_doc) + "\n", encoding="utf-8")
    dup_errs = "\n".join(verify_bundle(bundle).errors)
    assert "Duplicate provenance subject" in dup_errs
    assert "Malformed subject" in dup_errs

    empty_subj = json.loads(prov_lines[0])
    empty_subj["subject"] = []
    prov_path.write_text(json.dumps(empty_subj) + "\n", encoding="utf-8")
    assert "no subject entries" in "\n".join(verify_bundle(bundle).errors)
    prov_path.write_text(orig_prov, encoding="utf-8")

    oscal_path = bundle / "oscal-assessment-results.json"
    oscal_doc = json.loads(oscal_path.read_text(encoding="utf-8"))
    oscal_doc["snippet"] = "RAW_SOURCE_LEAK"
    oscal_path.write_text(json.dumps(oscal_doc) + "\n", encoding="utf-8")
    assert "SEC-06" in "\n".join(verify_bundle(bundle).errors)


def test_mandate5_compact_bounded_ansi_free_cli_json(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """QA-AI-TOKEN-ECON-01: compact ANSI-free JSON, PASS<=2KB, bounded FAIL<=8KB, --full."""
    from compliance_bundle.cli import _emit_output

    _emit_output({"msg": "\x1b[32mOK\x1b[0m", "items": ["\x1b[31mX\x1b[0m"], "n": 1}, as_json=True)
    raw_ok = capsys.readouterr().out.strip()
    assert "\n" not in raw_ok
    assert "\x1b[" not in raw_ok
    assert raw_ok == '{"items":["X"],"msg":"OK","n":1}'

    many_errs = [f"error-{i:03d}" for i in range(35)]
    _emit_output({"valid": False, "errors": many_errs}, as_json=True, limit=15, full=False)
    raw_fail = capsys.readouterr().out.strip()
    assert "\n" not in raw_fail
    assert len(raw_fail.encode("utf-8")) <= 8192
    fail_doc = json.loads(raw_fail)
    assert fail_doc["truncated"] is True
    assert fail_doc["remaining"] == 20
    assert len(fail_doc["errors"]) == 15

    _emit_output({"valid": False, "errors": many_errs}, as_json=True, limit=15, full=True)
    full_doc = json.loads(capsys.readouterr().out.strip())
    assert "truncated" not in full_doc
    assert len(full_doc["errors"]) == 35


def test_con16_streaming_gzip_bomb_non_utf8_and_manifest_privacy_fail_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """CON-16: Streaming archive cap, non-UTF-8 fail-closed, and manifest/.cosign.bundle SEC-06."""
    from compliance_bundle import _verify_archive

    monkeypatch.setattr(_verify_archive, "MAX_ARCHIVE_BYTES", 128 * 1024)
    bomb_arc = tmp_path / "bomb.tar.gz"
    with tarfile.open(bomb_arc, mode="w:gz") as tar:
        payload = b"\x00" * (256 * 1024)
        info = tarfile.TarInfo(name="bomb.json")
        info.size = len(payload)
        tar.addfile(info, io.BytesIO(payload))
    res_bomb = verify_bundle(bomb_arc)
    assert res_bomb.valid is False
    assert "exceeds maximum allowed uncompressed size" in "\n".join(res_bomb.errors)

    repo = create_nominal_repo(tmp_path / "repo-con16")
    bundle = tmp_path / "bundle-con16"
    build_bundle(
        BuildOptions(
            repo=repo,
            output=bundle,
            timestamp=FIXED_TS,
            attestation_key=FAKE_ATTESTATION_KEY,
        )
    )
    bad_utf8 = bundle / "oscal-assessment-results.json"
    orig_oscal = bad_utf8.read_bytes()
    bad_utf8.write_bytes(b"\xff\xfe\xfd invalid utf8")
    res_utf8 = verify_bundle(bundle)
    assert res_utf8.valid is False
    assert "Non-UTF-8" in "\n".join(res_utf8.errors)
    bad_utf8.write_bytes(orig_oscal)

    sidecar = bundle / "bundle-manifest.json.cosign.bundle"
    sidecar.write_text('{"note":"ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456"}\n', encoding="utf-8")
    res_sidecar = verify_bundle(bundle)
    assert res_sidecar.valid is False
    assert "SEC-06" in "\n".join(res_sidecar.errors)
