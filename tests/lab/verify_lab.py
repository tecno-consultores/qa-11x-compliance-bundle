# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""Embedded offline laboratory verifier for qa-11x-compliance-bundle (REQ-005).

Executes trimodal fixtures (virgin, nominal R1/R5/R6, degraded) and adversarial negative
mutants inside an ephemeral temp workspace, asserting < 60s runtime, bit-for-bit double-build
determinism, zero source-code/secret leakage, and strict Zero-Footprint immutability.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path
from typing import Any

LAB_ROOT = Path(__file__).resolve().parent
TESTS_ROOT = LAB_ROOT.parent
if str(TESTS_ROOT) not in sys.path:
    sys.path.insert(0, str(TESTS_ROOT))

from compliance_bundle._security import (  # noqa: E402
    AttestationError,
    ComplianceBundleError,
    DuplicateJsonKeyError,
    PathContainmentError,
    canonical_json_bytes,
    hmac_sha256_hex,
    redact_text,
    sha256_bytes,
    sha256_file,
)
from compliance_bundle.cli import BuildOptions, build_bundle  # noqa: E402
from compliance_bundle.collectors import (  # noqa: E402
    collect_attestation,
    collect_calm,
    collect_ci_gate,
    collect_mutation_summary,
    collect_sarif,
    collect_sarif_baseline,
)
from compliance_bundle.control_catalog import parse_frameworks  # noqa: E402
from compliance_bundle.provenance import (  # noqa: E402
    MANIFEST_FILENAME,
    PROVENANCE_FILENAME,
    SLSA_PROVENANCE_TYPE,
    SLSA_VSA_TYPE,
    verify_bundle,
)
from oscal_validator import validate_oscal_113  # noqa: E402

FIXTURES_DIR = LAB_ROOT / "fixtures"
MUTANTS_DIR = LAB_ROOT / "mutants"
MAX_RUNTIME_SECONDS = 60.0
FIXED_TS = "2026-12-14T12:00:00Z"
LAB_ATT_KEY = "fake-lab-attestation-key-0001"
LAB_SIGN_KEY = "fake-lab-signing-key-0002"


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def _snapshot_tree(root: Path) -> dict[str, str]:
    hashes: dict[str, str] = {}
    for path in sorted(root.rglob("*")):
        if "__pycache__" in path.parts or not path.is_file():
            continue
        hashes[path.relative_to(root).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    return hashes


def _write_signed_attestation(repo_dir: Path, manifest_sha: str | None) -> None:
    core: dict[str, Any] = {
        "schema_version": 1,
        "generated_at_utc": FIXED_TS,
        "git_head_sha": "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678",
        "git_tree_sha": "0123456789abcdef0123456789abcdef01234567",
        "worktree_clean": True,
        "manifest_sha256": manifest_sha,
        "verdict": "APTO PARA MERGE",
        "risk_level": "BAJO",
        "changed_files": ["src/audit.py"],
        "ast_dependents": [],
        "qa_evidence_stages": ["lint", "unit"],
        "release_gate": {"decision": "GO", "scope": "full"},
        "diff_coverage": {"status": "PASSED", "line_coverage_pct": 98.5, "branch_coverage_pct": 96},
        "breaker_health": {"blocked": False, "max_streak": 0, "total_oscillations": 0},
        "blocking_reasons": [],
    }
    canonical = canonical_json_bytes(core)
    doc = {
        **core,
        "attestation_sha256": sha256_bytes(canonical),
        "hmac_sha256": hmac_sha256_hex(LAB_ATT_KEY, canonical),
    }
    target = repo_dir / ".agents/artifacts/pr_verdict_attestation.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")


def _assert_zero_leaks(bundle_dir: Path) -> None:
    forbidden = (
        "RAW_SOURCE_SNIPPET",
        "fake-lab-token-12345678",
        "npm_fakeLabToken0001",
        "xoxb-fake-lab-1234567890",
    )
    for item in sorted(bundle_dir.rglob("*")):
        if not item.is_file():
            continue
        text = item.read_text(encoding="utf-8")
        _require(redact_text(text) == text, f"SEC-06 unredacted leak in {item.name}")
        for marker in forbidden:
            _require(marker not in text, f"Forbidden token '{marker}' leaked into {item.name}")


def _verify_virgin(work_root: Path) -> None:
    """REQ-005 virgin: produces deterministic CONDITIONAL bundle with valid OSCAL 1.1.3."""
    virgin_repo = work_root / "virgin-repo"
    shutil.copytree(FIXTURES_DIR / "virgin", virgin_repo)
    out_dir = work_root / "virgin-out"
    summary = build_bundle(BuildOptions(repo=virgin_repo, output=out_dir, timestamp=FIXED_TS))
    _require(summary["verdict"] == "CONDITIONAL", f"Expected CONDITIONAL, got {summary['verdict']}")
    oscal_doc = json.loads((out_dir / "oscal-assessment-results.json").read_text(encoding="utf-8"))
    _require(validate_oscal_113(oscal_doc) == [], "Virgin OSCAL 1.1.3 validation failed")
    _require(verify_bundle(out_dir).valid is True, "Virgin bundle verify failed")
    _assert_zero_leaks(out_dir)


def _assert_nominal_artifacts(out_a: Path, out_b: Path, arc_a: Path, arc_b: Path) -> None:
    for rel in (
        "oscal-assessment-results.json",
        "traceability-matrix.json",
        "traceability-matrix.csv",
        "EXECUTIVE_AUDIT_REPORT.md",
        PROVENANCE_FILENAME,
        MANIFEST_FILENAME,
    ):
        _require(sha256_file(out_a / rel) == sha256_file(out_b / rel), f"Non-deterministic {rel}")
    _require(sha256_file(arc_a) == sha256_file(arc_b), "Non-deterministic .tar.gz archive")
    oscal_doc = json.loads((out_a / "oscal-assessment-results.json").read_text(encoding="utf-8"))
    _require(validate_oscal_113(oscal_doc) == [], "Nominal OSCAL 1.1.3 validation failed")
    result = oscal_doc["assessment-results"]["results"][0]
    _require(len(result["observations"]) == 5, "Expected 5 observations incl. ci_gate_result.json")
    _require(len(result["risks"]) == 2, "Expected 2 VEX risks (CycloneDX + OpenVEX)")
    prov_lines = (out_a / PROVENANCE_FILENAME).read_text(encoding="utf-8").splitlines()
    _require(len(prov_lines) == 2, "Expected 2 JSONL provenance records (SLSA v1 + v1.1 VSA)")
    pred_types = [json.loads(line)["predicateType"] for line in prov_lines]
    _require(pred_types == [SLSA_PROVENANCE_TYPE, SLSA_VSA_TYPE], "Unexpected provenance types")


def _verify_nominal_r1_r5_r6(work_root: Path) -> Path:
    """REQ-005 nominal: R1 null manifest, R5 SBOM/CALM, R6 SARIF, double-build determinism."""
    nom_repo = work_root / "nominal-repo"
    shutil.copytree(FIXTURES_DIR / "nominal", nom_repo)
    _write_signed_attestation(nom_repo, manifest_sha=None)

    out_a = work_root / "nom-out-a"
    out_b = work_root / "nom-out-b"
    arc_a = work_root / "nom-a.tar.gz"
    arc_b = work_root / "nom-b.tar.gz"
    opts_a = BuildOptions(
        repo=nom_repo,
        output=out_a,
        timestamp=FIXED_TS,
        archive_path=arc_a,
        attestation_key=LAB_ATT_KEY,
        signing_key=LAB_SIGN_KEY,
    )
    opts_b = BuildOptions(
        repo=nom_repo,
        output=out_b,
        timestamp=FIXED_TS,
        archive_path=arc_b,
        attestation_key=LAB_ATT_KEY,
        signing_key=LAB_SIGN_KEY,
    )
    sum_a = build_bundle(opts_a)
    sum_b = build_bundle(opts_b)
    _require(sum_a["verdict"] == "PASS" and sum_b["verdict"] == "PASS", "Nominal must PASS")
    _assert_nominal_artifacts(out_a, out_b, arc_a, arc_b)
    _require(
        verify_bundle(arc_a, signing_key=LAB_SIGN_KEY, require_signature=True).valid is True,
        "Nominal .tar.gz verify failed",
    )
    _assert_zero_leaks(out_a)

    # REQ-004 REQ-005 REQ-006: --frameworks all double-build determinism + VEX linkage
    fw_a = work_root / "nom-fw-a"
    fw_b = work_root / "nom-fw-b"
    fw_arc_a = work_root / "nom-fw-a.tar.gz"
    fw_arc_b = work_root / "nom-fw-b.tar.gz"
    all_fws = parse_frameworks("all")
    build_bundle(
        BuildOptions(
            repo=nom_repo,
            output=fw_a,
            timestamp=FIXED_TS,
            archive_path=fw_arc_a,
            attestation_key=LAB_ATT_KEY,
            signing_key=LAB_SIGN_KEY,
            frameworks=all_fws,
        )
    )
    build_bundle(
        BuildOptions(
            repo=nom_repo,
            output=fw_b,
            timestamp=FIXED_TS,
            archive_path=fw_arc_b,
            attestation_key=LAB_ATT_KEY,
            signing_key=LAB_SIGN_KEY,
            frameworks=all_fws,
        )
    )
    _assert_nominal_artifacts(fw_a, fw_b, fw_arc_a, fw_arc_b)
    fw_oscal = json.loads((fw_a / "oscal-assessment-results.json").read_text(encoding="utf-8"))
    fw_risks = fw_oscal["assessment-results"]["results"][0]["risks"]
    eu_prop = {"name": "eu-cra-control", "value": "EU-CRA:Annex-I.2"}
    _require(
        all(eu_prop in risk["props"] for risk in fw_risks),
        "Multi-framework VEX EU-CRA linkage missing",
    )
    _assert_zero_leaks(fw_a)
    return out_a


def _assert_raises(exc_type: type[Exception], func: Any, *args: Any) -> None:
    raised = False
    try:
        func(*args)
    except exc_type:
        raised = True
    _require(raised, f"Expected {exc_type.__name__} from {func.__name__}")


def _verify_degraded(work_root: Path) -> None:
    """REQ-005 degraded: tampered attestation, snippet SARIF, duplicate keys, symlink escape."""
    deg_src = FIXTURES_DIR / "degraded"

    att_repo = work_root / "deg-att"
    (att_repo / ".agents/artifacts").mkdir(parents=True)
    shutil.copy2(
        deg_src / "tampered-attestation.json",
        att_repo / ".agents/artifacts/pr_verdict_attestation.json",
    )
    _assert_raises(AttestationError, collect_attestation, att_repo)

    snip_repo = work_root / "deg-snip"
    (snip_repo / ".agents/artifacts").mkdir(parents=True)
    shutil.copy2(deg_src / "snippet-sarif.json", snip_repo / ".agents/artifacts/leak.sarif")
    _assert_raises(ComplianceBundleError, collect_sarif, snip_repo)

    dup_repo = work_root / "deg-dup"
    (dup_repo / ".agents/artifacts").mkdir(parents=True)
    shutil.copy2(deg_src / "duplicate-keys.badjson", dup_repo / ".agents/artifacts/dup.sarif")
    _assert_raises(DuplicateJsonKeyError, collect_sarif, dup_repo)

    ci_repo = work_root / "deg-ci"
    (ci_repo / ".agents/artifacts").mkdir(parents=True)
    shutil.copy2(deg_src / "bad-ci-gate.json", ci_repo / ".agents/artifacts/ci_gate_result.json")
    _assert_raises(ComplianceBundleError, collect_ci_gate, ci_repo)

    sym_repo = work_root / "deg-sym"
    (sym_repo / ".agents/artifacts").mkdir(parents=True)
    outside = work_root / "outside.sarif"
    outside.write_text('{"version": "2.1.0", "runs": []}\n', encoding="utf-8")
    os.symlink(outside, sym_repo / ".agents/artifacts/escape.sarif")
    _assert_raises(PathContainmentError, collect_sarif, sym_repo)


def _verify_secret_mutant_redaction() -> None:
    raw_doc = json.loads((MUTANTS_DIR / "secret-tokens.json").read_text(encoding="utf-8"))
    for token in raw_doc["synthetic_tokens"]:
        scrubbed = redact_text(str(token))
        _require(scrubbed != token, f"SEC-06 failed to redact synthetic token: {token}")
        _require(redact_text(scrubbed) == scrubbed, "SEC-06 redaction must be idempotent")


def _verify_mutants(work_root: Path, nominal_bundle: Path) -> None:
    """REQ-005 mutants: 1-byte bit-flip, forged HMAC, missing subject, tar traversal, SEC-06."""
    _verify_secret_mutant_redaction()

    # 1. Single-byte bit-flip inside oscal-assessment-results.json
    flip_dir = work_root / "mut-bitflip"
    shutil.copytree(nominal_bundle, flip_dir)
    oscal_path = flip_dir / "oscal-assessment-results.json"
    raw = oscal_path.read_bytes()
    oscal_path.write_bytes(bytes([raw[0] ^ 0x01]) + raw[1:])
    _require(not verify_bundle(flip_dir, signing_key=LAB_SIGN_KEY).valid, "Bit-flip passed verify")

    # 2. Forged hmac_sha256 seal
    forged_dir = work_root / "mut-hmac"
    shutil.copytree(nominal_bundle, forged_dir)
    man_path = forged_dir / MANIFEST_FILENAME
    man_doc = json.loads(man_path.read_text(encoding="utf-8"))
    man_doc["hmac_sha256"] = "0" * 64
    man_path.write_text(json.dumps(man_doc, indent=2) + "\n", encoding="utf-8")
    _require(not verify_bundle(forged_dir, signing_key=LAB_SIGN_KEY).valid, "Forged HMAC passed")

    # 3. Missing provenance subject
    miss_dir = work_root / "mut-subject"
    shutil.copytree(nominal_bundle, miss_dir)
    prov_path = miss_dir / PROVENANCE_FILENAME
    recs = [json.loads(ln) for ln in prov_path.read_text(encoding="utf-8").splitlines()]
    recs[0]["subject"] = recs[0]["subject"][:-1]
    prov_path.write_text(
        "\n".join(json.dumps(r, sort_keys=True) for r in recs) + "\n", encoding="utf-8"
    )
    _require(not verify_bundle(miss_dir).valid, "Missing provenance subject passed verify")

    # 4. .tar.gz path traversal member
    evil_arc = work_root / "mut-traversal.tar.gz"
    with tarfile.open(evil_arc, mode="w:gz") as tar:
        info = tarfile.TarInfo(name="../escape.txt")
        payload = b"traversal"
        info.size = len(payload)
        tar.addfile(info, io.BytesIO(payload))
    _require(not verify_bundle(evil_arc).valid, "Traversal .tar.gz member passed verify")
    _verify_cosign_mutant(work_root)


def _verify_cosign_mutant(work_root: Path) -> None:
    """Offline Cosign detached sidecar roundtrip + 1-byte tamper mutant (M49, fail-closed)."""
    cosign_bin = shutil.which("cosign")
    _require(
        cosign_bin is not None,
        "Cosign binary missing in PATH; silent skip is forbidden (CON-16)",
    )
    assert cosign_bin is not None
    from compliance_bundle._cosign import CosignVerifyOptions, sidecar_path_for

    key_dir = work_root / "lab-cosign-keys"
    key_dir.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env["COSIGN_PASSWORD"] = ""
    subprocess.run(  # noqa: S603
        [cosign_bin, "generate-key-pair"],
        cwd=str(key_dir),
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    signed_out = work_root / "nominal-cosign-out"
    build_bundle(
        BuildOptions(
            repo=LAB_ROOT / "fixtures" / "nominal",
            output=signed_out,
            timestamp=FIXED_TS,
            attestation_key=LAB_ATT_KEY,
            signing_key=LAB_SIGN_KEY,
            cosign_key=key_dir / "cosign.key",
        )
    )
    ok_res = verify_bundle(
        signed_out,
        signing_key=LAB_SIGN_KEY,
        require_signature=True,
        cosign_options=CosignVerifyOptions(pub_key=key_dir / "cosign.pub", require_cosign=True),
    )
    _require(ok_res.valid and ok_res.cosign_status == "verified", "Cosign roundtrip failed")
    sc_path = sidecar_path_for(signed_out / MANIFEST_FILENAME)
    sc_doc = json.loads(sc_path.read_text(encoding="utf-8"))
    sig = str(sc_doc["messageSignature"]["signature"])
    sc_doc["messageSignature"]["signature"] = ("A" if sig[0] != "A" else "B") + sig[1:]
    sc_path.write_text(json.dumps(sc_doc), encoding="utf-8")
    bad_res = verify_bundle(
        signed_out,
        signing_key=LAB_SIGN_KEY,
        cosign_options=CosignVerifyOptions(pub_key=key_dir / "cosign.pub", require_cosign=True),
    )
    _require(not bad_res.valid, "Tampered Cosign sidecar passed verify")


def _verify_token_economy(work_root: Path, nominal_bundle: Path) -> None:
    """Verify QA-AI-TOKEN-ECON-01: compact ANSI-free JSON, PASS<=2KB, FAIL<=8KB, docs<=4KB/8KB."""
    import contextlib

    from compliance_bundle.cli import main as cli_main

    repo_root = LAB_ROOT.parent.parent
    _require((repo_root / "llms.txt").stat().st_size <= 4096, "llms.txt exceeds 4096 B")
    _require((repo_root / "AGENTS.md").stat().st_size <= 8192, "AGENTS.md exceeds 8192 B")

    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc_pass = cli_main(["verify", "--bundle", str(nominal_bundle), "--json"])
    pass_raw = buf.getvalue().strip()
    _require(rc_pass == 0, "PASS verify --json returned non-zero")
    _require("\n" not in pass_raw and "\x1b[" not in pass_raw, "PASS JSON not compact/ANSI-free")
    _require(len(pass_raw.encode("utf-8")) <= 2048, "PASS --json exceeded 2048 B")

    # Massive synthetic FAIL (>30 missing files in bundle manifest -> truncated <= 8192 B)
    massive_dir = work_root / "massive-fail-bundle"
    shutil.copytree(nominal_bundle, massive_dir)
    man_path = massive_dir / MANIFEST_FILENAME
    man_doc = json.loads(man_path.read_text(encoding="utf-8"))
    for i in range(35):
        man_doc["files"].append({"path": f"missing-{i:03d}.json", "sha256": "0" * 64, "bytes": 1})
    man_path.write_text(json.dumps(man_doc, indent=2) + "\n", encoding="utf-8")

    fail_buf = io.StringIO()
    with contextlib.redirect_stdout(fail_buf):
        rc_fail = cli_main(["verify", "--bundle", str(massive_dir), "--json"])
    fail_raw = fail_buf.getvalue().strip()
    _require(rc_fail == 1, "Massive broken bundle unexpectedly passed")
    _require("\n" not in fail_raw and "\x1b[" not in fail_raw, "FAIL JSON not compact/ANSI-free")
    _require(len(fail_raw.encode("utf-8")) <= 8192, "Massive FAIL --json exceeded 8192 B")
    fail_doc = json.loads(fail_raw)
    _require(fail_doc.get("truncated") is True, "Massive FAIL missing truncated=true")
    _require(int(fail_doc.get("remaining", 0)) > 0, "Massive FAIL missing remaining>0")


def _seed_wave45_repo(work_root: Path) -> Path:
    repo = work_root / "wave45-repo"
    shutil.copytree(FIXTURES_DIR / "nominal", repo)
    _write_signed_attestation(repo, manifest_sha=None)
    ci_path = repo / ".agents/artifacts/ci_gate_result.json"
    ci_doc = json.loads(ci_path.read_text(encoding="utf-8"))
    ci_doc["mutation_msi_pct"] = 92.5
    ci_doc["mutation_mode"] = "incremental"
    ci_doc["coverage"] = {
        "format": "cobertura",
        "source": "coverage.xml",
        "line_pct": 98.0,
        "branch_pct": 96.0,
        "lines_covered": 98,
        "lines_valid": 100,
        "branches_covered": 48,
        "branches_valid": 50,
    }
    ci_doc["tests"] = {
        "source": "junit.xml",
        "total": 25,
        "passed": 25,
        "failed": 0,
        "errors": 0,
        "skipped": 0,
    }
    ci_path.write_text(json.dumps(ci_doc, indent=2) + "\n", encoding="utf-8")
    mut_payload = {
        "schema_version": "1.0",
        "generated_at_utc": FIXED_TS,
        "mutation_mode": "incremental",
        "mutation_msi_pct": 92.5,
        "min_msi_pct": 80,
        "status": "PASSED",
        "scope_files": ["src/app.py"],
        "mutator": "ast-pytest",
    }
    mut_path = repo / ".agents/.cache/mutation_summary.json"
    mut_path.parent.mkdir(parents=True, exist_ok=True)
    mut_path.write_text(json.dumps(mut_payload, indent=2) + "\n", encoding="utf-8")
    bl_payload = {
        "schema_version": "1.0",
        "entries": [
            {
                "fingerprint": "a" * 64,
                "rule_id": "QA-STYLE-01",
                "severity": "LOW",
                "owner": "qa-lab",
                "reason": "Tracked brownfield remediation",
                "created_at": "2026-12-01T00:00:00Z",
                "expires_at": "2027-01-15T00:00:00Z",
            }
        ],
    }
    bl_path = repo / ".agents/sarif-baseline.json"
    bl_path.write_text(json.dumps(bl_payload, indent=2) + "\n", encoding="utf-8")
    calm_path = repo / "architecture/calm.json"
    calm_doc = json.loads(calm_path.read_text(encoding="utf-8"))
    calm_doc["relationships"] = [
        {
            "unique-id": "rel-lab-interacts",
            "relationship-type": {"interacts": {"actor": "lab-edge", "nodes": ["lab-api"]}},
        },
        {
            "unique-id": "rel-lab-deployed",
            "relationship-type": {"deployed-in": {"container": "lab-edge", "nodes": ["lab-api"]}},
        },
        {
            "unique-id": "rel-lab-composed",
            "relationship-type": {"composed-of": {"container": "lab-edge", "nodes": ["lab-pg17"]}},
        },
    ]
    calm_path.write_text(json.dumps(calm_doc, indent=2) + "\n", encoding="utf-8")
    return repo


def _verify_wave45_negative_mutants(work_root: Path) -> None:
    bad_mut = work_root / "deg-mut-skipped"
    mut_path = bad_mut / ".agents/.cache/mutation_summary.json"
    mut_path.parent.mkdir(parents=True)
    skipped_json = (
        '{"schema_version": "1.0", "mutation_mode": "skipped", "mutation_msi_pct": null}\n'
    )
    mut_path.write_text(skipped_json, encoding="utf-8")
    _assert_raises(ComplianceBundleError, collect_mutation_summary, bad_mut)

    bad_bl = work_root / "deg-bl-snippet"
    bl_path = bad_bl / ".agents/sarif-baseline.json"
    bl_path.parent.mkdir(parents=True)
    snippet_json = '{"schema_version": "1.0", "entries": [], "snippet": "RAW_SOURCE_SNIPPET"}\n'
    bl_path.write_text(snippet_json, encoding="utf-8")
    _assert_raises(ComplianceBundleError, collect_sarif_baseline, bad_bl)

    dup_bl = work_root / "deg-bl-dup"
    dup_path = dup_bl / ".agents/sarif-baseline.json"
    dup_path.parent.mkdir(parents=True)
    dup_json = '{"schema_version": "1.0", "entries": [], "entries": []}\n'
    dup_path.write_text(dup_json, encoding="utf-8")
    _assert_raises(DuplicateJsonKeyError, collect_sarif_baseline, dup_bl)

    sym_bl = work_root / "deg-bl-sym"
    (sym_bl / ".agents").mkdir(parents=True)
    outside = work_root / "outside-bl.json"
    outside.write_text('{"schema_version": "1.0", "entries": []}\n', encoding="utf-8")
    os.symlink(outside, sym_bl / ".agents/sarif-baseline.json")
    _assert_raises(PathContainmentError, collect_sarif_baseline, sym_bl)


def _verify_wave45_and_calm(work_root: Path) -> None:
    """M-06: verify Wave 4-5 evidence propagation, all 4 CALM relation types, and mutants."""
    repo = _seed_wave45_repo(work_root)
    rel_types = {rel.relationship_type for rel in collect_calm(repo).relationships}
    expected_types = {"connects", "interacts", "deployed-in", "composed-of"}
    _require(rel_types == expected_types, f"Expected all 4 CALM relation types, got {rel_types}")

    out_a, out_b = work_root / "w45-out-a", work_root / "w45-out-b"
    arc_a, arc_b = work_root / "w45-a.tar.gz", work_root / "w45-b.tar.gz"
    for out_dir, arc_path in ((out_a, arc_a), (out_b, arc_b)):
        res = build_bundle(
            BuildOptions(
                repo=repo,
                output=out_dir,
                timestamp=FIXED_TS,
                archive_path=arc_path,
                attestation_key=LAB_ATT_KEY,
                signing_key=LAB_SIGN_KEY,
            )
        )
        _require(res["verdict"] == "PASS", f"Expected Wave 4-5 PASS, got {res['verdict']}")
    _require(sha256_file(arc_a) == sha256_file(arc_b), "Wave 4-5 .tar.gz non-deterministic")
    _require(
        verify_bundle(arc_a, signing_key=LAB_SIGN_KEY, require_signature=True).valid is True,
        "Wave 4-5 archive verify failed",
    )
    oscal_doc = json.loads((out_a / "oscal-assessment-results.json").read_text(encoding="utf-8"))
    _require(validate_oscal_113(oscal_doc) == [], "Wave 4-5 OSCAL 1.1.3 validation failed")
    obs = oscal_doc["assessment-results"]["results"][0]["observations"]
    _require(len(obs) == 7, f"Expected 7 observations with Wave 4-5 artifacts, got {len(obs)}")
    _assert_zero_leaks(out_a)
    _verify_wave45_negative_mutants(work_root)


def run_lab() -> int:
    """Execute full offline embedded laboratory and assert Zero-Footprint + <60s budget."""
    started = time.monotonic()
    before_hashes = _snapshot_tree(LAB_ROOT)
    with tempfile.TemporaryDirectory(prefix="compliance-bundle-lab-") as tmp_dir:
        work_root = Path(tmp_dir)
        _verify_virgin(work_root)
        nominal_bundle = _verify_nominal_r1_r5_r6(work_root)
        _verify_wave45_and_calm(work_root)
        _verify_degraded(work_root)
        _verify_mutants(work_root, nominal_bundle)
        _verify_token_economy(work_root, nominal_bundle)
    elapsed = time.monotonic() - started
    after_hashes = _snapshot_tree(LAB_ROOT)
    _require(before_hashes == after_hashes, "Zero-Footprint violation: tests/lab/ was mutated")
    _require(elapsed < MAX_RUNTIME_SECONDS, f"Lab exceeded 60s budget ({elapsed:.2f}s)")
    print(
        "[qa-lab] PASS virgin+nominal(R1/R5/R6/OSCAL-1.1.3/VSA)+wave45(CALM4)+degraded+mutants"
        f"+token-econ (Zero-Footprint verified, {elapsed:.2f}s < 60.0s)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(run_lab())
