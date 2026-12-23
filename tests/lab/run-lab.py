#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""QA-LAB-11X-STD embedded offline laboratory runner for qa-11x-compliance-bundle."""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import json
import sys
import tarfile
import tempfile
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_DIR = REPO_ROOT / "src"
LAB_DIR = Path(__file__).resolve().parent
SCENARIOS_DIR = LAB_DIR / "scenarios"
for _p in (SRC_DIR, LAB_DIR):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import verify_lab  # noqa: E402

from compliance_bundle import _verify_archive  # noqa: E402
from compliance_bundle._verify_archive import extract_archive_safely  # noqa: E402
from compliance_bundle._verify_bundle import verify_bundle  # noqa: E402
from compliance_bundle.cli import main as cb_cli_main  # noqa: E402


def _snapshot_tree_sha256(root: Path) -> str:
    h = hashlib.sha256()
    for p in sorted(root.rglob("*")):
        if "__pycache__" in p.parts:
            continue
        rel = p.relative_to(root).as_posix()
        if p.is_file() and not p.is_symlink():
            h.update(rel.encode("utf-8") + b"\0" + hashlib.sha256(p.read_bytes()).digest())
    return h.hexdigest()


def _validate_manifest(doc: dict[str, Any], path: Path) -> None:
    req = {
        "schema_version",
        "scenario_id",
        "mode",
        "reference_date",
        "clock_phase",
        "expected_exit",
        "required_rules",
        "forbidden_rules",
        "runtime_assertions",
        "security_invariants",
    }
    missing = req - set(doc.keys())
    assert not missing, f"{path}: missing QA-LAB-11X-STD keys {sorted(missing)}"
    assert doc["runtime_assertions"]["forbid_silent_skip"] is True
    assert doc["runtime_assertions"]["zero_footprint_sha256"] is True


def _build_minimal_repo(ws: Path) -> None:
    art = ws / ".agents" / "artifacts"
    art.mkdir(parents=True, exist_ok=True)
    core: dict[str, Any] = {
        "schema_version": 1,
        "generated_at_utc": "2026-12-15T12:00:00Z",
        "git_head_sha": "a" * 40,
        "git_tree_sha": "b" * 40,
        "worktree_clean": True,
        "manifest_sha256": None,
        "verdict": "APTO PARA MERGE",
        "risk_level": "BAJO",
        "changed_files": ["src/app.py"],
        "ast_dependents": [],
        "qa_evidence_stages": ["lint", "unit"],
        "release_gate": {"decision": "GO", "scope": "full"},
        "diff_coverage": {"status": "PASS", "line_coverage_pct": 98.0, "branch_coverage_pct": 96.0},
        "breaker_health": {"blocked": False, "max_streak": 0, "total_oscillations": 0},
        "blocking_reasons": [],
    }
    canon = json.dumps(core, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )
    att = {**core, "attestation_sha256": hashlib.sha256(canon).hexdigest()}
    (art / "pr_verdict_attestation.json").write_text(json.dumps(att) + "\n", encoding="utf-8")


def _build_verified_minimal_bundle(tmp: Path) -> Path:
    ws = tmp / "ws"
    out = tmp / "bundle"
    _build_minimal_repo(ws)
    cli_args = [
        "build",
        "--repo",
        str(ws),
        "--output",
        str(out),
        "--timestamp",
        "2026-12-15T12:00:00Z",
    ]
    with contextlib.redirect_stdout(io.StringIO()):
        rc = cb_cli_main(cli_args)
    assert rc == 0
    res = verify_bundle(out)
    assert res.valid, res.errors
    return out


def _scenario_virgin_minimal(tmp: Path) -> set[str]:
    _build_verified_minimal_bundle(tmp)
    return {"MINIMAL_BUNDLE_VERIFIED"}


def _scenario_degraded_zero_sbom(tmp: Path) -> set[str]:
    out = _build_verified_minimal_bundle(tmp)
    manifest = json.loads((out / "bundle-manifest.json").read_text(encoding="utf-8"))
    if manifest.get("resolved_counts", {}).get("sbom", 0) == 0:
        return {"DEGRADED_ZERO_SBOM_HANDLED"}
    return set()


def _scenario_nominal_multiframework(_tmp: Path) -> set[str]:
    with contextlib.redirect_stdout(io.StringIO()):
        rc = verify_lab.run_lab()
    assert rc == 0, f"verify_lab.run_lab() failed with rc={rc}"
    return {"EXISTING_VERIFY_LAB_OK", "FAIL_CLOSED_COSIGN_ENFORCED"}


def _check_tar_traversal(tmp: Path) -> bool:
    trav_tar = tmp / "trav.tar.gz"
    with tarfile.open(trav_tar, "w:gz") as tf:
        ti = tarfile.TarInfo("../escape.txt")
        data = b"escape"
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))
    try:
        extract_archive_safely(trav_tar, tmp / "stage-trav")
    except Exception:
        return True
    return False


def _check_streaming_bomb(tmp: Path) -> bool:
    bomb_tar = tmp / "bomb.tar.gz"
    with tarfile.open(bomb_tar, "w:gz") as tf:
        ti = tarfile.TarInfo("bundle/huge.txt")
        payload = b"A" * (256 * 1024)
        ti.size = len(payload)
        tf.addfile(ti, io.BytesIO(payload))
    orig_cap = _verify_archive.MAX_ARCHIVE_BYTES
    try:
        _verify_archive.MAX_ARCHIVE_BYTES = 128 * 1024
        try:
            extract_archive_safely(bomb_tar, tmp / "stage-bomb")
        except Exception:
            return True
    finally:
        _verify_archive.MAX_ARCHIVE_BYTES = orig_cap
    return False


def _scenario_gzip_bomb_and_traversal(tmp: Path) -> set[str]:
    rules: set[str] = set()
    if _check_tar_traversal(tmp):
        rules.add("TAR_TRAVERSAL_REJECTED")
    if _check_streaming_bomb(tmp):
        rules.add("STREAMING_BOMB_REJECTED")
    return rules


def _scenario_secret_leak(tmp: Path) -> set[str]:
    rules: set[str] = set()
    out = _build_verified_minimal_bundle(tmp)
    m_path = out / "bundle-manifest.json"
    orig_m = m_path.read_text(encoding="utf-8")
    m_doc = json.loads(orig_m)
    m_doc["repository"] = "org/ghp_123456789012345678901234567890123456"
    m_path.write_text(json.dumps(m_doc) + "\n", encoding="utf-8")
    res1 = verify_bundle(out)
    if any("SEC-06" in e for e in res1.errors):
        rules.add("MANIFEST_SECRET_BLOCKED_SEC06")
    m_path.write_text(orig_m, encoding="utf-8")
    cosign_path = out / "bundle-manifest.json.cosign.bundle"
    cosign_path.write_text('{"leak":"npm_12345678901234567890"}\n', encoding="utf-8")
    res2 = verify_bundle(out)
    if any("SEC-06" in e for e in res2.errors):
        rules.add("COSIGN_SECRET_BLOCKED_SEC06")
    return rules


_SCENARIO_HANDLERS: dict[str, Callable[[Path], set[str]]] = {
    "01-virgin-minimal-attestation": _scenario_virgin_minimal,
    "02-nominal-multiframework-cosign": _scenario_nominal_multiframework,
    "03-degraded-missing-optional-sbom": _scenario_degraded_zero_sbom,
    "04-trap-streaming-gzip-bomb-and-traversal": _scenario_gzip_bomb_and_traversal,
    "05-trap-secret-leak-in-manifest-and-cosign": _scenario_secret_leak,
}


def _run_scenario(sid: str, expected: dict[str, Any]) -> dict[str, Any]:
    handler = _SCENARIO_HANDLERS.get(sid)
    if handler is None:
        raise AssertionError(f"Unknown scenario_id: {sid}")
    with tempfile.TemporaryDirectory(prefix="qa-cb-lab-") as tmp_s:
        rules = handler(Path(tmp_s))

    for req_r in expected["required_rules"]:
        assert req_r in rules, f"{sid}: missing required rule {req_r} (got {sorted(rules)})"
    for forb_r in expected["forbidden_rules"]:
        assert forb_r not in rules, f"{sid}: forbidden rule {forb_r} triggered"
    return {
        "scenario_id": sid,
        "mode": expected["mode"],
        "status": "PASS",
        "exit_code": expected["expected_exit"],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="QA-LAB-11X-STD runner for qa-11x-compliance-bundle"
    )
    parser.add_argument("--scenario", default="")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    t0 = time.monotonic()
    before_sha = _snapshot_tree_sha256(SCENARIOS_DIR)
    manifests = sorted(SCENARIOS_DIR.glob("*/expected-findings.json"))
    if args.scenario:
        manifests = [m for m in manifests if m.parent.name == args.scenario]
    if not manifests:
        raise SystemExit("forbid_silent_skip: 0 scenarios matched")

    results: list[dict[str, Any]] = []
    for mpath in manifests:
        doc = json.loads(mpath.read_text(encoding="utf-8"))
        _validate_manifest(doc, mpath)
        results.append(_run_scenario(doc["scenario_id"], doc))

    after_sha = _snapshot_tree_sha256(SCENARIOS_DIR)
    assert before_sha == after_sha, "Zero-Footprint SHA-256 violation"

    payload = {
        "schema_version": "1.0.0",
        "standard": "QA-LAB-11X-STD",
        "repo": "qa-11x-compliance-bundle",
        "status": "PASS",
        "scenarios_passed": len(results),
        "zero_footprint_sha256": after_sha[:16],
        "duration_s": round(time.monotonic() - t0, 3),
        "results": results,
    }
    if args.json:
        print(json.dumps(payload, separators=(",", ":")))
    else:
        print(
            f"PASS qa-11x-compliance-bundle QA-LAB-11X-STD "
            f"({len(results)}/{len(results)} scenarios, zero-footprint={after_sha[:12]})"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
