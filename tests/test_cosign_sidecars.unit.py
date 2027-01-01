# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""Offline unit & integration tests for M49 Cosign detached `.cosign.bundle` sidecars."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from bundle_fixtures import FAKE_ATTESTATION_KEY, FAKE_SIGNING_KEY, FIXED_TS, create_nominal_repo
from compliance_bundle._cosign import (
    COSIGN_SIDECAR_SUFFIX,
    CosignVerifyOptions,
    assert_private_key_safe,
    sidecar_path_for,
    sign_artifact_offline,
    verify_bundle_cosign,
)
from compliance_bundle._security import ComplianceBundleError
from compliance_bundle.cli import BuildOptions, build_bundle, main
from compliance_bundle.provenance import MANIFEST_FILENAME, PROVENANCE_FILENAME, verify_bundle


def _generate_ephemeral_keypair(key_dir: Path) -> tuple[Path, Path]:
    key_dir.mkdir(parents=True, exist_ok=True)
    cosign_bin = shutil.which("cosign")
    assert cosign_bin is not None
    env = os.environ.copy()
    env["COSIGN_PASSWORD"] = ""
    subprocess.run(  # noqa: S603
        [cosign_bin, "generate-key-pair"],
        cwd=str(key_dir),
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    return key_dir / "cosign.key", key_dir / "cosign.pub"


@pytest.mark.skipif(shutil.which("cosign") is None, reason="cosign binary required")
def test_cosign_sign_verify_roundtrip_i1_byte_identical_and_archive(
    tmp_path: Path, monkeypatch: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    """Sign provenance & manifest offline preserving I1 bit-identical root files & .tar.gz."""
    repo_dir = create_nominal_repo(tmp_path / "repo")
    out_unsigned = tmp_path / "out-unsigned"
    out_signed = tmp_path / "out-signed"
    arc_signed = tmp_path / "signed.tar.gz"
    priv_key, pub_key = _generate_ephemeral_keypair(tmp_path / "keys-ext")
    other_priv, other_pub = _generate_ephemeral_keypair(tmp_path / "keys-other")
    assert other_priv.is_file()

    monkeypatch.setenv("QA11X_ATTESTATION_KEY", FAKE_ATTESTATION_KEY)
    monkeypatch.setenv("COMPLIANCE_SIGNING_KEY", FAKE_SIGNING_KEY)

    rc_u = main(
        [
            "build",
            "--repo",
            str(repo_dir),
            "--output",
            str(out_unsigned),
            "--timestamp",
            FIXED_TS,
            "--json",
        ]
    )
    assert rc_u == 0
    capsys.readouterr()

    rc_s = main(
        [
            "build",
            "--repo",
            str(repo_dir),
            "--output",
            str(out_signed),
            "--timestamp",
            FIXED_TS,
            "--cosign-key",
            str(priv_key),
            "--archive",
            str(arc_signed),
            "--json",
        ]
    )
    assert rc_s == 0
    build_json = json.loads(capsys.readouterr().out)
    assert build_json["cosign_signed"] is True
    assert len(build_json["cosign_sidecars"]) == 2

    # I1 non-mutation invariant: manifest and provenance bytes are 100% identical to unsigned build
    assert (out_signed / MANIFEST_FILENAME).read_bytes() == (
        out_unsigned / MANIFEST_FILENAME
    ).read_bytes()
    assert (out_signed / PROVENANCE_FILENAME).read_bytes() == (
        out_unsigned / PROVENANCE_FILENAME
    ).read_bytes()

    # Verify dir & .tar.gz offline with --cosign-pub --require-cosign
    for target in (out_signed, arc_signed):
        rc_v = main(
            [
                "verify",
                "--bundle",
                str(target),
                "--require-signature",
                "--cosign-pub",
                str(pub_key),
                "--require-cosign",
                "--json",
            ]
        )
        assert rc_v == 0
        v_doc = json.loads(capsys.readouterr().out)
        assert v_doc["valid"] is True
        assert v_doc["cosign_status"] == "verified"

    # Backward compatible verify without --cosign-pub (present_unverified)
    unver = verify_bundle(out_signed, signing_key=FAKE_SIGNING_KEY)
    assert unver.valid is True
    assert unver.cosign_status == "present_unverified"

    # --require-cosign without --cosign-pub fails closed
    no_pub = verify_bundle(
        out_signed,
        signing_key=FAKE_SIGNING_KEY,
        cosign_options=CosignVerifyOptions(require_cosign=True),
    )
    assert no_pub.valid is False
    assert no_pub.cosign_status == "missing_key"

    # Wrong public key fails closed
    wrong = verify_bundle(
        out_signed,
        signing_key=FAKE_SIGNING_KEY,
        cosign_options=CosignVerifyOptions(pub_key=other_pub, require_cosign=True),
    )
    assert wrong.valid is False
    assert wrong.cosign_status == "invalid"

    # 1-byte tamper on sidecar bundle fails closed
    tamper_dir = tmp_path / "tamper-sidecar"
    shutil.copytree(out_signed, tamper_dir)
    sidecar = sidecar_path_for(tamper_dir / MANIFEST_FILENAME)
    doc = json.loads(sidecar.read_text(encoding="utf-8"))
    sig = str(doc["messageSignature"]["signature"])
    doc["messageSignature"]["signature"] = ("A" if sig[0] != "A" else "B") + sig[1:]
    sidecar.write_text(json.dumps(doc), encoding="utf-8")
    tampered = verify_bundle(
        tamper_dir,
        signing_key=FAKE_SIGNING_KEY,
        cosign_options=CosignVerifyOptions(pub_key=pub_key),
    )
    assert tampered.valid is False
    assert tampered.cosign_status == "invalid"


def test_cosign_error_paths_and_security_guards(tmp_path: Path, monkeypatch: Any) -> None:
    """Cover fail-closed key placement, symlinks, partial sidecars, missing binary, and I1."""
    repo_dir = create_nominal_repo(tmp_path / "repo")
    out_dir = tmp_path / "out"
    build_bundle(BuildOptions(repo=repo_dir, output=out_dir, timestamp=FIXED_TS))

    # Unsigned bundle with --require-cosign or --cosign-pub fails closed
    status_miss, errs_miss = verify_bundle_cosign(out_dir, CosignVerifyOptions(require_cosign=True))
    assert status_miss == "missing"
    assert errs_miss

    # Partial sidecar (only 1 of 2) fails closed
    (out_dir / f"{MANIFEST_FILENAME}{COSIGN_SIDECAR_SUFFIX}").write_text("{}\n", encoding="utf-8")
    status_part, errs_part = verify_bundle_cosign(out_dir)
    assert status_part == "invalid"
    assert any("QA-COSIGN-PARTIAL" in e for e in errs_part)

    # Corrupt non-dict JSON sidecar fails closed
    (out_dir / f"{PROVENANCE_FILENAME}{COSIGN_SIDECAR_SUFFIX}").write_text("[]\n", encoding="utf-8")
    fake_pub = tmp_path / "pub.pem"
    fake_pub.write_text("PUB\n", encoding="utf-8")
    status_bad, errs_bad = verify_bundle_cosign(out_dir, CosignVerifyOptions(pub_key=fake_pub))
    assert status_bad == "invalid"
    assert any("JSON object" in e for e in errs_bad)

    # Duplicate JSON key or unreadable sidecar + missing/symlink pub key
    (out_dir / f"{PROVENANCE_FILENAME}{COSIGN_SIDECAR_SUFFIX}").write_text(
        '{"a":1,"a":2}\n', encoding="utf-8"
    )
    status_dup, errs_dup = verify_bundle_cosign(out_dir, CosignVerifyOptions(pub_key=fake_pub))
    assert status_dup == "invalid"
    assert any("QA-COSIGN-INVALID" in e for e in errs_dup)

    status_nopub, _ = verify_bundle_cosign(
        out_dir, CosignVerifyOptions(pub_key=tmp_path / "missing.pub")
    )
    assert status_nopub == "invalid"

    sym_pub = tmp_path / "sym.pub"
    sym_pub.symlink_to(fake_pub)
    status_sympub, _ = verify_bundle_cosign(out_dir, CosignVerifyOptions(pub_key=sym_pub))
    assert status_sympub == "invalid"

    # Private key safety guards: symlink, missing, inside repo, inside .git worktree
    ext_key = tmp_path / "ext.key"
    ext_key.write_text("KEY\n", encoding="utf-8")
    sym_key = tmp_path / "sym.key"
    sym_key.symlink_to(ext_key)
    with pytest.raises(ComplianceBundleError, match="SEC-PATH-01"):
        assert_private_key_safe(sym_key, (repo_dir,))
    with pytest.raises(ComplianceBundleError, match="QA-COSIGN-NO-KEY"):
        assert_private_key_safe(tmp_path / "absent.key", (repo_dir,))
    in_repo_key = repo_dir / "leak.key"
    in_repo_key.write_text("KEY\n", encoding="utf-8")
    with pytest.raises(ComplianceBundleError, match="QA-COSIGN-KEY-IN-REPO"):
        assert_private_key_safe(in_repo_key, (repo_dir,))
    git_dir = tmp_path / "other-git"
    (git_dir / ".git").mkdir(parents=True)
    in_git_key = git_dir / "leak.key"
    in_git_key.write_text("KEY\n", encoding="utf-8")
    with pytest.raises(ComplianceBundleError, match="QA-COSIGN-KEY-IN-REPO"):
        assert_private_key_safe(in_git_key, (repo_dir,))

    # Missing cosign binary fails closed
    monkeypatch.setenv("QA11X_COSIGN_BIN", "nonexistent-cosign-bin-xyz")
    with pytest.raises(ComplianceBundleError, match="QA-COSIGN-NO-BIN"):
        build_bundle(
            BuildOptions(
                repo=repo_dir,
                output=tmp_path / "o2",
                timestamp=FIXED_TS,
                cosign_key=ext_key,
            )
        )
    monkeypatch.delenv("QA11X_COSIGN_BIN", raising=False)

    # Stubbed cosign returning exit 1, non-dict JSON, and I1 mutation guard (noexec /tmp safe)
    art = tmp_path / "art.json"
    art.write_text("{}\n", encoding="utf-8")

    def _fail_cmd(_args: list[str], _env: dict[str, str] | None = None) -> tuple[int, str]:
        return 1, "boom"

    monkeypatch.setattr("compliance_bundle._cosign._run_cosign_cmd", _fail_cmd)
    with pytest.raises(ComplianceBundleError, match="QA-COSIGN-SIGN-FAILED"):
        sign_artifact_offline(art, ext_key, "cosign")

    def _arr_cmd(args: list[str], _env: dict[str, str] | None = None) -> tuple[int, str]:
        Path(args[args.index("--bundle") + 1]).write_text("[]\n", encoding="utf-8")
        return 0, ""

    monkeypatch.setattr("compliance_bundle._cosign._run_cosign_cmd", _arr_cmd)
    with pytest.raises(ComplianceBundleError, match="JSON root must be an object"):
        sign_artifact_offline(art, ext_key, "cosign")

    def _mut_cmd(args: list[str], _env: dict[str, str] | None = None) -> tuple[int, str]:
        Path(args[args.index("--bundle") + 1]).write_text("{}\n", encoding="utf-8")
        Path(args[-1]).write_text("{}\nmut\n", encoding="utf-8")
        return 0, ""

    monkeypatch.setattr("compliance_bundle._cosign._run_cosign_cmd", _mut_cmd)
    with pytest.raises(ComplianceBundleError, match="I1"):
        sign_artifact_offline(art, ext_key, "cosign")


def test_cosign_bin_guard_timeout_and_pass_redaction(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Reject untrusted QA11X_COSIGN_BIN, bound timeout, and redact COSIGN_PASSWORD."""
    from compliance_bundle._cosign import _resolve_cosign_binary, _run_cosign_cmd

    monkeypatch.setenv("QA11X_COSIGN_BIN", "sh")
    with pytest.raises(ComplianceBundleError, match="QA-COSIGN-INVALID-BIN"):
        _resolve_cosign_binary()
    monkeypatch.delenv("QA11X_COSIGN_BIN", raising=False)

    def _raise_timeout(*_a: object, **_k: object) -> object:
        raise subprocess.TimeoutExpired(cmd=["cosign"], timeout=60)

    monkeypatch.setattr(subprocess, "run", _raise_timeout)
    rc, msg = _run_cosign_cmd(["cosign", "version"])
    assert rc == 124
    assert "timed out" in msg

    class _Proc:
        returncode = 1
        stderr = "bad key secret-cb-pass failed"
        stdout = ""

    monkeypatch.setattr(subprocess, "run", lambda *_a, **_k: _Proc())
    rc2, msg2 = _run_cosign_cmd(["cosign", "sign-blob"], {"COSIGN_PASSWORD": "secret-cb-pass"})
    assert rc2 == 1
    assert "secret-cb-pass" not in msg2
    assert "[REDACTED]" in msg2
