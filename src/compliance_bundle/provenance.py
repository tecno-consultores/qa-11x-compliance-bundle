# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""in-toto SLSA v1 provenance, signed bundle manifest, and fail-closed offline verifier."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from compliance_bundle import __version__
from compliance_bundle._security import (
    ComplianceBundleError,
    canonical_json_bytes,
    constant_time_equals,
    deterministic_uuid,
    hmac_sha256_hex,
    load_json_strict,
    resolve_contained_path,
    sha256_bytes,
    sha256_file,
)
from compliance_bundle.collectors import CollectedEvidence

IN_TOTO_STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
SLSA_PROVENANCE_TYPE = "https://slsa.dev/provenance/v1"
BUILD_TYPE = "https://qa-11x.tecnoconsultores.net/compliance-bundle/v1"
BUILDER_ID = "https://github.com/tecno-consultores/qa-11x-compliance-bundle"
SIGNING_KEY_ENV = "COMPLIANCE_SIGNING_KEY"
MANIFEST_FILENAME = "bundle-manifest.json"
PROVENANCE_FILENAME = "provenance.intoto.jsonl"


@dataclass(frozen=True)
class BundleFileEntry:
    """Single deterministic file digest record inside `bundle-manifest.json`."""

    path: str
    sha256: str
    size_bytes: int

    def to_dict(self) -> dict[str, Any]:
        """Serialize entry to JSON dictionary."""
        return {"path": self.path, "sha256": self.sha256, "size_bytes": self.size_bytes}


@dataclass(frozen=True)
class ManifestContext:
    """Metadata required to assemble `bundle-manifest.json`."""

    repository: str
    commit_sha: str
    timestamp: str
    verdict: str


@dataclass(frozen=True)
class VerificationResult:
    """Fail-closed bundle integrity verification result."""

    valid: bool
    errors: tuple[str, ...]
    checked_files: int
    hmac_status: str
    verdict: str
    repository: str
    commit_sha: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize verification result to JSON dictionary."""
        return {
            "valid": self.valid,
            "errors": list(self.errors),
            "checked_files": self.checked_files,
            "hmac_status": self.hmac_status,
            "verdict": self.verdict,
            "repository": self.repository,
            "commit_sha": self.commit_sha,
        }


def build_in_toto_statement(
    evidence: CollectedEvidence,
    subjects: tuple[BundleFileEntry, ...],
    timestamp: str,
    lang: str,
) -> dict[str, Any]:
    """Build deterministic in-toto Statement v1 with SLSA Provenance v1 predicate."""
    ordered_subjects = sorted(subjects, key=lambda item: item.path)
    resolved_deps = [
        {"uri": f"repo://{digest.rel_path}", "digest": {"sha256": digest.sha256}}
        for digest in evidence.all_source_digests()
    ]
    invocation_seed = f"in-toto:{evidence.repo_name}:{evidence.commit_sha}:{timestamp}"
    return {
        "_type": IN_TOTO_STATEMENT_TYPE,
        "subject": [
            {"name": item.path, "digest": {"sha256": item.sha256}} for item in ordered_subjects
        ],
        "predicateType": SLSA_PROVENANCE_TYPE,
        "predicate": {
            "buildDefinition": {
                "buildType": BUILD_TYPE,
                "externalParameters": {
                    "repository": evidence.repo_name,
                    "commitSha": evidence.commit_sha,
                    "lang": lang,
                },
                "resolvedDependencies": resolved_deps,
            },
            "runDetails": {
                "builder": {
                    "id": BUILDER_ID,
                    "version": {"qa-11x-compliance-bundle": __version__},
                },
                "metadata": {
                    "invocationId": deterministic_uuid(invocation_seed),
                    "startedOn": timestamp,
                    "finishedOn": timestamp,
                },
            },
        },
    }


def render_in_toto_jsonl(statement: dict[str, Any]) -> str:
    """Serialize in-toto statement as canonical single-line JSONL."""
    return json.dumps(statement, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n"


def build_bundle_manifest(
    context: ManifestContext,
    files: tuple[BundleFileEntry, ...],
    signing_key: str | None = None,
) -> dict[str, Any]:
    """Build deterministic `bundle-manifest.json` with SHA-256 and optional HMAC-SHA256 seal."""
    ordered = sorted(files, key=lambda item: item.path)
    core: dict[str, Any] = {
        "schema_version": 1,
        "bundle_version": __version__,
        "generated_at_utc": context.timestamp,
        "repository": context.repository,
        "commit_sha": context.commit_sha,
        "verdict": context.verdict,
        "files": [entry.to_dict() for entry in ordered],
    }
    canonical = canonical_json_bytes(core)
    manifest: dict[str, Any] = {
        **core,
        "manifest_sha256": sha256_bytes(canonical),
    }
    if signing_key:
        manifest["hmac_sha256"] = hmac_sha256_hex(signing_key, canonical)
    return manifest


def _verify_manifest_sha256(canonical: bytes, declared_sha: Any) -> list[str]:
    computed_sha = sha256_bytes(canonical)
    if isinstance(declared_sha, str) and constant_time_equals(computed_sha, declared_sha):
        return []
    return ["bundle-manifest.json manifest_sha256 mismatch"]


def _check_manifest_seal(
    manifest: dict[str, Any],
    signing_key: str | None,
    require_signature: bool,
) -> tuple[str, list[str]]:
    core = {k: v for k, v in manifest.items() if k not in {"manifest_sha256", "hmac_sha256"}}
    canonical = canonical_json_bytes(core)
    errors = _verify_manifest_sha256(canonical, manifest.get("manifest_sha256"))
    hmac_status, hmac_err = _verify_manifest_hmac(
        canonical, manifest.get("hmac_sha256"), signing_key, require_signature
    )
    if hmac_err is not None:
        errors.append(hmac_err)
    return hmac_status, errors


def _verify_keyed_manifest_hmac(
    canonical: bytes, declared_hmac: Any, signing_key: str
) -> tuple[str, str | None]:
    if not isinstance(declared_hmac, str) or not declared_hmac:
        return ("missing", "bundle-manifest.json missing hmac_sha256 while signing key is set")
    if constant_time_equals(hmac_sha256_hex(signing_key, canonical), declared_hmac):
        return ("verified", None)
    return ("invalid", "bundle-manifest.json hmac_sha256 verification failed")


def _verify_manifest_hmac(
    canonical: bytes,
    declared_hmac: Any,
    signing_key: str | None,
    require_signature: bool,
) -> tuple[str, str | None]:
    if signing_key:
        return _verify_keyed_manifest_hmac(canonical, declared_hmac, signing_key)
    if require_signature:
        return ("missing", "Signature required but COMPLIANCE_SIGNING_KEY is not set")
    has_sig = isinstance(declared_hmac, str) and bool(declared_hmac)
    return ("present_unverified" if has_sig else "unsigned", None)


def _list_bundle_files(bundle_dir: Path) -> tuple[set[str], list[str]]:
    root_real = bundle_dir.resolve()
    actual: set[str] = set()
    errors: list[str] = []
    for item in sorted(root_real.rglob("*"), key=lambda p: p.as_posix()):
        rel = item.relative_to(root_real).as_posix()
        try:
            safe = resolve_contained_path(root_real, rel)
        except ComplianceBundleError as exc:
            errors.append(str(exc))
            continue
        if safe.is_file() and rel != MANIFEST_FILENAME:
            actual.add(rel)
    return actual, errors


def _compare_file_digest_and_size(safe: Path, rel: str, entry: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    expected_sha = str(entry.get("sha256", ""))
    if not constant_time_equals(expected_sha, sha256_file(safe)):
        errors.append(f"SHA-256 mismatch for {rel}")
    if entry.get("size_bytes") != safe.stat().st_size:
        errors.append(f"Size mismatch for {rel}")
    return errors


def _verify_single_file(bundle_dir: Path, entry: Any) -> tuple[str | None, list[str]]:
    if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
        return (None, ["Malformed file entry in bundle-manifest.json"])
    rel = entry["path"]
    try:
        safe = resolve_contained_path(bundle_dir, rel)
    except ComplianceBundleError as exc:
        return (rel, [str(exc)])
    if not safe.is_file():
        return (rel, [f"Missing artifact: {rel}"])
    return (rel, _compare_file_digest_and_size(safe, rel, entry))


def _check_unexpected_files(actual_files: set[str], expected_map: dict[str, str]) -> list[str]:
    unexpected = sorted(actual_files - set(expected_map.keys()))
    return [f"Unexpected file in bundle directory: {extra}" for extra in unexpected]


def _verify_manifest_files(
    bundle_dir: Path, manifest: dict[str, Any]
) -> tuple[dict[str, str], list[str]]:
    raw_files = manifest.get("files")
    if not isinstance(raw_files, list) or not raw_files:
        return ({}, ["bundle-manifest.json has no file entries"])
    actual_files, errors = _list_bundle_files(bundle_dir)
    expected_map: dict[str, str] = {}
    for entry in raw_files:
        rel, item_errors = _verify_single_file(bundle_dir, entry)
        errors.extend(item_errors)
        if rel is not None:
            expected_map[rel] = str(entry.get("sha256", ""))
    errors.extend(_check_unexpected_files(actual_files, expected_map))
    return expected_map, errors


def _verify_single_subject(subj: Any, expected_map: dict[str, str]) -> str | None:
    if not isinstance(subj, dict):
        return "Malformed subject in provenance.intoto.jsonl"
    name = str(subj.get("name", ""))
    raw_digest = subj.get("digest")
    digest_obj: dict[str, Any] = raw_digest if isinstance(raw_digest, dict) else {}
    subj_sha = str(digest_obj.get("sha256", ""))
    manifest_sha = expected_map.get(name)
    if manifest_sha is None or not constant_time_equals(manifest_sha, subj_sha):
        return f"Provenance subject digest mismatch for {name}"
    return None


def _verify_provenance_subjects(subjects: Any, expected_map: dict[str, str]) -> list[str]:
    if not isinstance(subjects, list) or not subjects:
        return ["provenance.intoto.jsonl has no subject entries"]
    errors: list[str] = []
    for subj in subjects:
        err = _verify_single_subject(subj, expected_map)
        if err is not None:
            errors.append(err)
    return errors


def _validate_provenance_envelope(
    statement: dict[str, Any], expected_map: dict[str, str]
) -> list[str]:
    errors: list[str] = []
    if statement.get("_type") != IN_TOTO_STATEMENT_TYPE:
        errors.append("provenance.intoto.jsonl invalid _type")
    if statement.get("predicateType") != SLSA_PROVENANCE_TYPE:
        errors.append("provenance.intoto.jsonl invalid predicateType")
    errors.extend(_verify_provenance_subjects(statement.get("subject"), expected_map))
    return errors


def _verify_provenance(bundle_dir: Path, expected_map: dict[str, str]) -> list[str]:
    if PROVENANCE_FILENAME not in expected_map:
        return ["provenance.intoto.jsonl missing from bundle-manifest.json"]
    try:
        statement = load_json_strict(bundle_dir, PROVENANCE_FILENAME)
    except ComplianceBundleError as exc:
        return [f"Invalid {PROVENANCE_FILENAME}: {exc}"]
    if not isinstance(statement, dict):
        return ["provenance.intoto.jsonl must contain a JSON object"]
    return _validate_provenance_envelope(statement, expected_map)


def _failed_verification(error: str) -> VerificationResult:
    return VerificationResult(
        valid=False,
        errors=(error,),
        checked_files=0,
        hmac_status="error",
        verdict="UNKNOWN",
        repository="UNKNOWN",
        commit_sha="UNKNOWN",
    )


def verify_bundle(
    bundle_dir: Path,
    signing_key: str | None = None,
    require_signature: bool = False,
) -> VerificationResult:
    """Verify bundle SHA-256 digests, in-toto provenance, and optional HMAC fail-closed."""
    if not bundle_dir.is_dir():
        return _failed_verification(f"Bundle directory not found: {bundle_dir}")
    try:
        manifest = load_json_strict(bundle_dir, MANIFEST_FILENAME)
    except ComplianceBundleError as exc:
        return _failed_verification(str(exc))
    if not isinstance(manifest, dict):
        return _failed_verification("bundle-manifest.json root must be a JSON object")
    hmac_status, errors = _check_manifest_seal(manifest, signing_key, require_signature)
    expected_map, file_errors = _verify_manifest_files(bundle_dir, manifest)
    errors.extend(file_errors)
    errors.extend(_verify_provenance(bundle_dir, expected_map))
    return VerificationResult(
        valid=len(errors) == 0,
        errors=tuple(errors),
        checked_files=len(expected_map),
        hmac_status=hmac_status,
        verdict=str(manifest.get("verdict", "UNKNOWN")),
        repository=str(manifest.get("repository", "UNKNOWN")),
        commit_sha=str(manifest.get("commit_sha", "UNKNOWN")),
    )
