# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""Fail-closed offline verifier for compliance bundle directories and `.tar.gz` archives."""

from __future__ import annotations

import tarfile
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from compliance_bundle._cosign import (
    COSIGN_SIDECAR_FILES,
    CosignVerifyOptions,
    verify_bundle_cosign,
)
from compliance_bundle._sarif_validate import assert_no_forbidden_sarif_keys
from compliance_bundle._security import (
    ComplianceBundleError,
    canonical_json_bytes,
    constant_time_equals,
    hmac_sha256_hex,
    load_json_strict,
    parse_json_strict,
    redact_text,
    resolve_contained_path,
    sha256_bytes,
    sha256_file,
)
from compliance_bundle._verify_archive import extract_archive_safely

IN_TOTO_STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
SLSA_PROVENANCE_TYPE = "https://slsa.dev/provenance/v1"
SLSA_VSA_TYPE = "https://slsa.dev/verification_summary/v1"
ALLOWED_PREDICATE_TYPES: frozenset[str] = frozenset({SLSA_PROVENANCE_TYPE, SLSA_VSA_TYPE})
MANIFEST_FILENAME = "bundle-manifest.json"
PROVENANCE_FILENAME = "provenance.intoto.jsonl"
OSCAL_ARTIFACT_NAME = "oscal-assessment-results.json"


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
    cosign_status: str = "unsigned"

    def to_dict(self) -> dict[str, Any]:
        """Serialize verification result to JSON dictionary."""
        payload: dict[str, Any] = {
            "valid": self.valid,
            "errors": list(self.errors),
            "checked_files": self.checked_files,
            "hmac_status": self.hmac_status,
            "verdict": self.verdict,
            "repository": self.repository,
            "commit_sha": self.commit_sha,
        }
        if self.cosign_status != "unsigned":
            payload["cosign_status"] = self.cosign_status
        return payload


def _failed_verification(error: str) -> VerificationResult:
    return VerificationResult(
        valid=False,
        errors=(error,),
        checked_files=0,
        hmac_status="error",
        verdict="UNKNOWN",
        repository="UNKNOWN",
        commit_sha="UNKNOWN",
        cosign_status="error",
    )


def _verify_manifest_schema(manifest: dict[str, Any]) -> list[str]:
    schema_ver = manifest.get("schema_version")
    if isinstance(schema_ver, bool) or schema_ver != 1:
        return [f"bundle-manifest.json unsupported schema_version: {schema_ver!r}"]
    return []


def _verify_manifest_sha256(canonical: bytes, declared_sha: Any) -> list[str]:
    computed_sha = sha256_bytes(canonical)
    if isinstance(declared_sha, str) and constant_time_equals(computed_sha, declared_sha):
        return []
    return ["bundle-manifest.json manifest_sha256 mismatch"]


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


def _check_manifest_seal(
    manifest: dict[str, Any],
    signing_key: str | None,
    require_signature: bool,
) -> tuple[str, list[str]]:
    errors = _verify_manifest_schema(manifest)
    core = {k: v for k, v in manifest.items() if k not in {"manifest_sha256", "hmac_sha256"}}
    canonical = canonical_json_bytes(core)
    errors.extend(_verify_manifest_sha256(canonical, manifest.get("manifest_sha256")))
    hmac_status, hmac_err = _verify_manifest_hmac(
        canonical, manifest.get("hmac_sha256"), signing_key, require_signature
    )
    if hmac_err is not None:
        errors.append(hmac_err)
    return hmac_status, errors


def _is_manifest_tracked_file(safe: Path, rel: str) -> bool:
    return safe.is_file() and rel != MANIFEST_FILENAME and rel not in COSIGN_SIDECAR_FILES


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
        if _is_manifest_tracked_file(safe, rel):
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


def _verify_single_subject(
    subj: Any, expected_map: dict[str, str]
) -> tuple[str | None, str | None]:
    if not isinstance(subj, dict):
        return (None, "Malformed subject in provenance.intoto.jsonl")
    name = str(subj.get("name", ""))
    raw_digest = subj.get("digest")
    digest_obj: dict[str, Any] = raw_digest if isinstance(raw_digest, dict) else {}
    subj_sha = str(digest_obj.get("sha256", ""))
    manifest_sha = expected_map.get(name)
    if manifest_sha is None or not constant_time_equals(manifest_sha, subj_sha):
        return (name, f"Provenance subject digest mismatch for {name}")
    return (name, None)


def _check_missing_subjects(seen: set[str], expected_map: dict[str, str]) -> list[str]:
    required = set(expected_map.keys()) - {PROVENANCE_FILENAME}
    missing = sorted(required - seen)
    if missing:
        return [f"Provenance missing required subject(s): {', '.join(missing)}"]
    return []


def _record_subject_name(name: str | None, seen: set[str], errors: list[str]) -> None:
    if name is None:
        return
    if name in seen:
        errors.append(f"Duplicate provenance subject: {name}")
    seen.add(name)


def _verify_provenance_subjects(subjects: Any, expected_map: dict[str, str]) -> list[str]:
    if not isinstance(subjects, list) or not subjects:
        return ["provenance.intoto.jsonl has no subject entries"]
    errors: list[str] = []
    seen: set[str] = set()
    for subj in subjects:
        name, err = _verify_single_subject(subj, expected_map)
        if err is not None:
            errors.append(err)
        _record_subject_name(name, seen, errors)
    errors.extend(_check_missing_subjects(seen, expected_map))
    return errors


def _validate_provenance_envelope(
    statement: dict[str, Any], expected_map: dict[str, str]
) -> tuple[str, list[str]]:
    errors: list[str] = []
    if statement.get("_type") != IN_TOTO_STATEMENT_TYPE:
        errors.append("provenance.intoto.jsonl invalid _type")
    pred_type = str(statement.get("predicateType", ""))
    if pred_type not in ALLOWED_PREDICATE_TYPES:
        errors.append(f"provenance.intoto.jsonl invalid predicateType: {pred_type}")
    errors.extend(_verify_provenance_subjects(statement.get("subject"), expected_map))
    return pred_type, errors


def _parse_provenance_lines(bundle_dir: Path) -> list[Any]:
    safe = resolve_contained_path(bundle_dir, PROVENANCE_FILENAME)
    lines = [line for line in safe.read_text(encoding="utf-8").splitlines() if line.strip()]
    if not lines:
        raise ComplianceBundleError("provenance.intoto.jsonl is empty")
    return [
        parse_json_strict(line, f"{PROVENANCE_FILENAME}:L{idx}")
        for idx, line in enumerate(lines, start=1)
    ]


def _validate_provenance_records(records: list[Any], expected_map: dict[str, str]) -> list[str]:
    errors: list[str] = []
    seen_predicates: list[str] = []
    for record in records:
        if not isinstance(record, dict):
            errors.append("provenance.intoto.jsonl records must be JSON objects")
            continue
        pred_type, rec_errors = _validate_provenance_envelope(record, expected_map)
        seen_predicates.append(pred_type)
        errors.extend(rec_errors)
    if SLSA_PROVENANCE_TYPE not in seen_predicates:
        errors.append("provenance.intoto.jsonl missing SLSA provenance v1 record")
    return errors


def _verify_provenance(bundle_dir: Path, expected_map: dict[str, str]) -> list[str]:
    if PROVENANCE_FILENAME not in expected_map:
        return ["provenance.intoto.jsonl missing from bundle-manifest.json"]
    try:
        records = _parse_provenance_lines(bundle_dir)
    except (ComplianceBundleError, OSError) as exc:
        return [f"Invalid {PROVENANCE_FILENAME}: {exc}"]
    return _validate_provenance_records(records, expected_map)


def _decode_bundle_bytes(raw_bytes: bytes, rel: str) -> tuple[str, list[str]]:
    try:
        return raw_bytes.decode("utf-8"), []
    except UnicodeDecodeError:
        return raw_bytes.decode("latin-1"), [
            f"[SEC-06] Non-UTF-8 byte sequence detected in {rel} (fail-closed)"
        ]


def _read_bundle_text_fail_closed(bundle_dir: Path, rel: str) -> tuple[str, list[str]]:
    try:
        safe = resolve_contained_path(bundle_dir, rel)
    except ComplianceBundleError as exc:
        return "", [f"[SEC-06] Unsafe path during privacy scan for {rel}: {exc}"]
    if not safe.is_file():
        return "", []
    try:
        raw_bytes = safe.read_bytes()
    except OSError as exc:
        return "", [f"[SEC-06] Unreadable bundle file during privacy scan ({rel}): {exc}"]
    return _decode_bundle_bytes(raw_bytes, rel)


def _check_single_file_privacy(bundle_dir: Path, rel: str) -> list[str]:
    text, read_errors = _read_bundle_text_fail_closed(bundle_dir, rel)
    errors = list(read_errors)
    if not text:
        return errors
    if redact_text(text) != text:
        errors.append(f"[SEC-06] Unredacted secret or local host path detected in {rel}")
    if rel == OSCAL_ARTIFACT_NAME and not read_errors:
        errors.extend(_check_oscal_no_source_keys(text, rel))
    return errors


def _check_oscal_no_source_keys(text: str, rel: str) -> list[str]:
    try:
        assert_no_forbidden_sarif_keys(parse_json_strict(text, rel), rel)
    except ComplianceBundleError as exc:
        return [str(exc)]
    return []


def _collect_privacy_targets(bundle_dir: Path, expected_map: dict[str, str]) -> list[str]:
    targets = set(expected_map)
    targets.add(MANIFEST_FILENAME)
    for extra in sorted(bundle_dir.glob("*.cosign.bundle")):
        if extra.is_file():
            targets.add(extra.name)
    return sorted(targets)


def _verify_bundle_privacy(bundle_dir: Path, expected_map: dict[str, str]) -> list[str]:
    errors: list[str] = []
    for rel in _collect_privacy_targets(bundle_dir, expected_map):
        errors.extend(_check_single_file_privacy(bundle_dir, rel))
    return errors


def _verify_bundle_dir(
    bundle_dir: Path,
    signing_key: str | None,
    require_signature: bool,
    cosign_options: CosignVerifyOptions | None = None,
) -> VerificationResult:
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
    errors.extend(_verify_bundle_privacy(bundle_dir, expected_map))
    cosign_status, cosign_errors = verify_bundle_cosign(bundle_dir, cosign_options)
    errors.extend(cosign_errors)
    return VerificationResult(
        valid=len(errors) == 0,
        errors=tuple(errors),
        checked_files=len(expected_map),
        hmac_status=hmac_status,
        verdict=str(manifest.get("verdict", "UNKNOWN")),
        repository=str(manifest.get("repository", "UNKNOWN")),
        commit_sha=str(manifest.get("commit_sha", "UNKNOWN")),
        cosign_status=cosign_status,
    )


def verify_bundle(
    bundle_dir: Path,
    signing_key: str | None = None,
    require_signature: bool = False,
    cosign_options: CosignVerifyOptions | None = None,
) -> VerificationResult:
    """Verify bundle dir or `.tar.gz` SHA-256 digests, provenance, HMAC, and Cosign sidecars."""
    if bundle_dir.is_file():
        with tempfile.TemporaryDirectory(prefix="qa11x-verify-") as tmp_dir:
            stage_dir = Path(tmp_dir)
            try:
                extract_archive_safely(bundle_dir, stage_dir)
            except (ComplianceBundleError, tarfile.TarError, OSError, EOFError) as exc:
                return _failed_verification(f"Invalid bundle archive: {exc}")
            return _verify_bundle_dir(stage_dir, signing_key, require_signature, cosign_options)
    if not bundle_dir.is_dir():
        return _failed_verification(f"Bundle directory not found: {bundle_dir}")
    return _verify_bundle_dir(bundle_dir, signing_key, require_signature, cosign_options)
