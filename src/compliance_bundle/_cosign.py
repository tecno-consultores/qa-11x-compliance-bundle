# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""Offline Cosign v3 detached `.cosign.bundle` sidecar signing & verification (M49)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess  # nosec B404
import tempfile
from dataclasses import dataclass
from pathlib import Path

from compliance_bundle._security import (
    ComplianceBundleError,
    parse_json_strict,
    redact_text,
    resolve_contained_path,
    sha256_file,
)

COSIGN_SIDECAR_SUFFIX = ".cosign.bundle"
COSIGN_BIN_ENV = "QA11X_COSIGN_BIN"
COSIGN_TIMEOUT_SECONDS = 60
PROVENANCE_NAME = "provenance.intoto.jsonl"
MANIFEST_NAME = "bundle-manifest.json"
COSIGN_TARGET_FILES: tuple[str, ...] = (PROVENANCE_NAME, MANIFEST_NAME)
COSIGN_SIDECAR_FILES: frozenset[str] = frozenset(
    f"{name}{COSIGN_SIDECAR_SUFFIX}" for name in COSIGN_TARGET_FILES
)
_OFFLINE_SIGNING_CONFIG = (
    '{"mediaType":"application/vnd.dev.sigstore.signingconfig.v0.2+json",'
    '"rekorTlogConfig":{},"tsaConfig":{}}\n'
)


@dataclass(frozen=True)
class CosignVerifyOptions:
    """Optional offline Cosign sidecar verification parameters."""

    pub_key: Path | None = None
    require_cosign: bool = False


def sidecar_path_for(artifact: Path) -> Path:
    """Return canonical detached `.cosign.bundle` path for an artifact."""
    return artifact.with_name(f"{artifact.name}{COSIGN_SIDECAR_SUFFIX}")


def _resolve_cosign_binary() -> str:
    candidate = os.environ.get(COSIGN_BIN_ENV) or "cosign"
    resolved = shutil.which(candidate)
    if not resolved:
        raise ComplianceBundleError(
            "[QA-COSIGN-NO-BIN] 'cosign' binary not found on PATH "
            "(run inside pinned sinfallas/base-python-uv:3.15)."
        )
    if not Path(resolved).name.startswith("cosign"):
        raise ComplianceBundleError(
            f"[QA-COSIGN-INVALID-BIN] Untrusted {COSIGN_BIN_ENV} executable rejected: {candidate!r}"
        )
    return resolved


def _find_git_root(path: Path) -> Path | None:
    cur = path if path.is_dir() else path.parent
    for parent in (cur, *cur.parents):
        if (parent / ".git").exists():
            return parent
    return None


def _is_inside_forbidden_root(resolved: Path, forbidden_roots: tuple[Path, ...]) -> bool:
    return any(resolved.is_relative_to(root.resolve()) for root in forbidden_roots)


def assert_private_key_safe(key_path: Path, forbidden_roots: tuple[Path, ...]) -> Path:
    """Fail closed if private key is missing, symlinked, or inside a repo/bundle worktree."""
    if key_path.is_symlink():
        raise ComplianceBundleError(f"[SEC-PATH-01] Symlink private key rejected: {key_path}")
    resolved = key_path.resolve()
    if not resolved.is_file():
        raise ComplianceBundleError(f"[QA-COSIGN-NO-KEY] Private key file not found: {key_path}")
    if _is_inside_forbidden_root(resolved, forbidden_roots):
        raise ComplianceBundleError(
            "[QA-COSIGN-KEY-IN-REPO] Private key must reside outside repository/bundle "
            "directories (SEC-06/SEC-10)."
        )
    if _find_git_root(resolved) is not None:
        raise ComplianceBundleError(
            "[QA-COSIGN-KEY-IN-REPO] Private key must not live inside any Git worktree."
        )
    return resolved


def _redact_cosign_pass(text: str, env: dict[str, str]) -> str:
    secret = env.get("COSIGN_PASSWORD", "")
    if secret and secret in text:
        return text.replace(secret, "[REDACTED]")
    return text


def _run_cosign_cmd(args: list[str], extra_env: dict[str, str] | None = None) -> tuple[int, str]:
    env = os.environ.copy()
    if extra_env:
        env.update(extra_env)
    try:
        proc = subprocess.run(  # noqa: S603  # nosec B603
            args,
            capture_output=True,
            text=True,
            check=False,
            env=env,
            timeout=COSIGN_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired:
        return 124, f"cosign timed out after {COSIGN_TIMEOUT_SECONDS}s"
    msg = redact_text(_redact_cosign_pass((proc.stderr or proc.stdout).strip(), env))
    return proc.returncode, msg


def _write_sidecar_atomic(target: Path, payload: str) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, raw_tmp = tempfile.mkstemp(dir=target.parent, prefix=".cosign-", suffix=".tmp")
    tmp_path = Path(raw_tmp)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload)
        tmp_path.chmod(0o644)
        os.replace(tmp_path, target)
    finally:
        if tmp_path.exists():
            tmp_path.unlink()


def _invoke_cosign_sign_blob(artifact: Path, key_path: Path, cosign_bin: str) -> str:
    with tempfile.TemporaryDirectory(prefix="qa11x-cosign-") as tmp_dir:
        tmp_root = Path(tmp_dir)
        cfg_path = tmp_root / "signing-config.json"
        cfg_path.write_text(_OFFLINE_SIGNING_CONFIG, encoding="utf-8")
        raw_bundle = tmp_root / "out.cosign.bundle"
        cmd = [
            cosign_bin,
            "sign-blob",
            "--yes",
            "--key",
            str(key_path),
            "--signing-config",
            str(cfg_path),
            "--bundle",
            str(raw_bundle),
            "--",
            str(artifact),
        ]
        pass_env = {"COSIGN_PASSWORD": os.environ.get("COSIGN_PASSWORD", "")}
        rc, detail = _run_cosign_cmd(cmd, pass_env)
        if rc != 0 or not raw_bundle.is_file():
            raise ComplianceBundleError(f"[QA-COSIGN-SIGN-FAILED] {detail or f'exit {rc}'}")
        return raw_bundle.read_text(encoding="utf-8")


def sign_artifact_offline(artifact: Path, key_path: Path, cosign_bin: str) -> Path:
    """Sign one artifact offline producing `<artifact>.cosign.bundle` without mutating artifact."""
    before_sha = sha256_file(artifact)
    bundle_out = sidecar_path_for(artifact)
    payload = _invoke_cosign_sign_blob(artifact, key_path, cosign_bin)
    parsed = parse_json_strict(payload, bundle_out.name)
    if not isinstance(parsed, dict):
        raise ComplianceBundleError("[QA-COSIGN-INVALID] Bundle JSON root must be an object")
    _write_sidecar_atomic(bundle_out, json.dumps(parsed, indent=2) + "\n")
    if sha256_file(artifact) != before_sha:
        raise ComplianceBundleError("[I1] Artifact bytes mutated during offline Cosign signing")
    return bundle_out


def sign_bundle_artifacts(bundle_dir: Path, key_path: Path, repo_root: Path) -> list[str]:
    """Emit detached `.cosign.bundle` sidecars for provenance and bundle-manifest (`I1`)."""
    safe_key = assert_private_key_safe(key_path, (repo_root, bundle_dir))
    cosign_bin = _resolve_cosign_binary()
    emitted: list[str] = []
    for name in COSIGN_TARGET_FILES:
        target = resolve_contained_path(bundle_dir, name)
        sidecar = sign_artifact_offline(target, safe_key, cosign_bin)
        emitted.append(sidecar.name)
    return emitted


def _verify_one_sidecar(bundle_dir: Path, name: str, pub_key: Path, cosign_bin: str) -> str | None:
    sidecar_rel = f"{name}{COSIGN_SIDECAR_SUFFIX}"
    try:
        art_path = resolve_contained_path(bundle_dir, name)
        sidecar_path = resolve_contained_path(bundle_dir, sidecar_rel)
        raw = sidecar_path.read_text(encoding="utf-8")
        doc = parse_json_strict(raw, sidecar_rel)
    except (ComplianceBundleError, OSError) as exc:
        return f"[QA-COSIGN-INVALID] {sidecar_rel}: {exc}"
    if not isinstance(doc, dict):
        return f"[QA-COSIGN-INVALID] {sidecar_rel} root must be a JSON object"
    cmd = [
        cosign_bin,
        "verify-blob",
        "--key",
        str(pub_key),
        "--bundle",
        str(sidecar_path),
        "--insecure-ignore-tlog=true",
        "--",
        str(art_path),
    ]
    rc, detail = _run_cosign_cmd(cmd)
    if rc != 0:
        return f"[QA-COSIGN-VERIFY-FAILED] {name}: {detail or f'exit {rc}'}"
    return None


def _resolve_pub_key(pub_key: Path) -> Path:
    if pub_key.is_symlink():
        raise ComplianceBundleError(f"[SEC-PATH-01] Symlink public key rejected: {pub_key}")
    resolved = pub_key.resolve()
    if not resolved.is_file():
        raise ComplianceBundleError(f"[QA-COSIGN-NO-PUB] Public key file not found: {pub_key}")
    return resolved


def _verify_all_sidecars(bundle_dir: Path, pub_key: Path) -> tuple[str, list[str]]:
    try:
        safe_pub = _resolve_pub_key(pub_key)
        cosign_bin = _resolve_cosign_binary()
    except ComplianceBundleError as exc:
        return ("invalid", [str(exc)])
    errors: list[str] = []
    for name in COSIGN_TARGET_FILES:
        err = _verify_one_sidecar(bundle_dir, name, safe_pub, cosign_bin)
        if err is not None:
            errors.append(err)
    return ("verified", []) if not errors else ("invalid", errors)


def _eval_absent_sidecars(opts: CosignVerifyOptions) -> tuple[str, list[str]]:
    if opts.require_cosign or opts.pub_key is not None:
        return (
            "missing",
            ["[QA-COSIGN-MISSING] Detached .cosign.bundle sidecars required but absent"],
        )
    return ("unsigned", [])


def _eval_present_sidecars(bundle_dir: Path, opts: CosignVerifyOptions) -> tuple[str, list[str]]:
    if opts.pub_key is None:
        if opts.require_cosign:
            return ("missing_key", ["[QA-COSIGN-NO-PUB] --require-cosign requires --cosign-pub"])
        return ("present_unverified", [])
    return _verify_all_sidecars(bundle_dir, opts.pub_key)


def _has_sidecar(bundle_dir: Path, name: str) -> bool:
    candidate = bundle_dir / f"{name}{COSIGN_SIDECAR_SUFFIX}"
    return candidate.exists() or candidate.is_symlink()


def _count_present_sidecars(bundle_dir: Path) -> int:
    return sum(1 for name in COSIGN_TARGET_FILES if _has_sidecar(bundle_dir, name))


def verify_bundle_cosign(
    bundle_dir: Path, options: CosignVerifyOptions | None = None
) -> tuple[str, list[str]]:
    """Verify optional detached `.cosign.bundle` sidecars fail-closed."""
    opts = options if options is not None else CosignVerifyOptions()
    present_count = _count_present_sidecars(bundle_dir)
    if present_count == 0:
        return _eval_absent_sidecars(opts)
    if present_count != len(COSIGN_TARGET_FILES):
        return (
            "invalid",
            ["[QA-COSIGN-PARTIAL] Incomplete detached .cosign.bundle sidecars in bundle"],
        )
    return _eval_present_sidecars(bundle_dir, opts)
