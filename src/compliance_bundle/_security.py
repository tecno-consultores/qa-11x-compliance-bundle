# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""Security, path containment (SEC-PATH-01), strict JSON, redaction, and crypto helpers."""

from __future__ import annotations

import datetime
import hashlib
import hmac
import json
import os
import re
import tempfile
import uuid
from pathlib import Path
from typing import Any

NAMESPACE_QA11X = uuid.UUID("7f3b5c42-9a1d-5e40-8b2c-11c0a11eb001")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

_REDACTION_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?"
            r"-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (
        re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]{8,}"),
        r"\1[REDACTED_TOKEN]",
    ),
    (
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
        "[REDACTED_JWT]",
    ),
    (
        re.compile(
            r"\b(?:(?:ghp|gho|ghu|ghs|ghr|github_pat|npm)_[A-Za-z0-9_-]{8,}"
            r"|(?:glpat|sk)-[A-Za-z0-9_-]{8,}|AKIA[0-9A-Z]{12,}"
            r"|xox[baprs]-[A-Za-z0-9-]{10,})\b"
        ),
        "[REDACTED_SECRET]",
    ),
    (
        re.compile(r"(?i)\b(sig=)[A-Za-z0-9%+/=_-]{12,}"),
        r"\1[REDACTED_AZURE_SAS]",
    ),
    (
        re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s:@]+):([^/\s@]+)@"),
        r"\1[REDACTED_USER]:[REDACTED_PASS]@",
    ),
    (
        re.compile(
            r"(?i)\b(password|passwd|secret|api[_-]?key|access[_-]?token|private[_-]?key)\s*([:=])\s*['\"]?[^\s'\",;}{]{4,}['\"]?"
        ),
        r"\1\2[REDACTED]",
    ),
    (
        re.compile(r"(?:/home|/Users)/[A-Za-z0-9._-]+"),
        "<LOCAL_HOME>",
    ),
)


class ComplianceBundleError(Exception):
    """Base error raised by qa-11x-compliance-bundle."""


class PathContainmentError(ComplianceBundleError):
    """Raised when a path escapes the workspace boundary (SEC-PATH-01)."""


class DuplicateJsonKeyError(ComplianceBundleError):
    """Raised when JSON input contains duplicate object keys."""


class AttestationError(ComplianceBundleError):
    """Raised when pr_verdict_attestation.json fails cryptographic verification."""


class VerificationError(ComplianceBundleError):
    """Raised when bundle integrity verification fails."""


def is_sha256_hex(value: Any) -> bool:
    """Return True when value is a 64-character lowercase hexadecimal SHA-256 string."""
    return isinstance(value, str) and bool(_SHA256_HEX_RE.match(value))


def _assert_no_nul(raw: str) -> None:
    if "\x00" in raw:
        raise PathContainmentError("[SEC-PATH-01] Path contains NUL byte")


def _check_symlink_components(root_real: Path, candidate: Path) -> None:
    parts = candidate.relative_to(root_real).parts
    cursor = root_real
    for part in parts:
        cursor = cursor / part
        if cursor.is_symlink():
            target = cursor.resolve()
            if not target.is_relative_to(root_real):
                raise PathContainmentError(f"[SEC-PATH-01] Symlink escapes workspace root: {part}")


def resolve_contained_path(root: Path, target: Path | str) -> Path:
    """Resolve `target` within `root`, rejecting traversal and escaping symlinks."""
    raw = str(target)
    _assert_no_nul(raw)
    root_real = root.resolve()
    candidate = Path(raw)
    joined = candidate if candidate.is_absolute() else root_real / candidate
    lexical = Path(os.path.normpath(str(joined)))
    if not lexical.is_relative_to(root_real):
        raise PathContainmentError(f"[SEC-PATH-01] Path escapes workspace root: {raw}")
    _check_symlink_components(root_real, lexical)
    resolved = joined.resolve()
    if not resolved.is_relative_to(root_real):
        raise PathContainmentError(f"[SEC-PATH-01] Resolved path escapes workspace root: {raw}")
    return resolved


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise DuplicateJsonKeyError(f"Duplicate JSON key rejected: {key}")
        result[key] = value
    return result


def parse_json_strict(text: str, source_label: str) -> Any:
    """Parse JSON strictly, rejecting duplicate object keys and malformed syntax."""
    try:
        return json.loads(text, object_pairs_hook=_reject_duplicate_keys)
    except DuplicateJsonKeyError:
        raise
    except json.JSONDecodeError as exc:
        raise ComplianceBundleError(f"Invalid JSON in {source_label}: {exc.msg}") from exc


def load_json_strict(root: Path, target: Path | str) -> Any:
    """Read and strictly parse a contained JSON file inside `root`."""
    safe_path = resolve_contained_path(root, target)
    try:
        content = safe_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ComplianceBundleError(f"Failed to read {target}: {exc}") from exc
    return parse_json_strict(content, str(target))


def canonical_json_bytes(payload: Any) -> bytes:
    """Serialize payload to deterministic compact UTF-8 JSON bytes."""
    rendered = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return rendered.encode("utf-8")


def format_json_deterministic(payload: Any) -> str:
    """Serialize payload to deterministic pretty-printed UTF-8 JSON with trailing LF."""
    return json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def sha256_bytes(data: bytes) -> str:
    """Compute lowercase hexadecimal SHA-256 digest of bytes."""
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    """Compute lowercase hexadecimal SHA-256 digest of a file in chunks."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def hmac_sha256_hex(secret_key: str, data: bytes) -> str:
    """Compute lowercase hexadecimal HMAC-SHA256 digest."""
    return hmac.new(secret_key.encode("utf-8"), data, hashlib.sha256).hexdigest()


def constant_time_equals(expected: str, actual: str) -> bool:
    """Compare two digest strings using constant-time hmac.compare_digest."""
    return hmac.compare_digest(expected.encode("utf-8"), actual.encode("utf-8"))


def redact_text(text: str) -> str:
    """Apply SEC-06 secret and local path redaction without leaking credentials."""
    cleaned = text
    for pattern, replacement in _REDACTION_PATTERNS:
        cleaned = pattern.sub(replacement, cleaned)
    return cleaned


def _parse_iso_datetime(cleaned: str, raw_timestamp: str) -> datetime.datetime:
    iso_text = f"{cleaned[:-1]}+00:00" if cleaned.endswith("Z") else cleaned
    try:
        parsed = datetime.datetime.fromisoformat(iso_text)
    except ValueError as exc:
        raise ComplianceBundleError(f"Invalid ISO-8601 timestamp: {raw_timestamp}") from exc
    return parsed.replace(tzinfo=datetime.UTC) if parsed.tzinfo is None else parsed


def parse_iso_utc(raw_timestamp: str) -> datetime.datetime:
    """Parse a non-empty ISO-8601 timestamp string into a UTC-aware datetime."""
    cleaned = raw_timestamp.strip()
    if not cleaned:
        raise ComplianceBundleError("Empty ISO-8601 timestamp")
    return _parse_iso_datetime(cleaned, raw_timestamp).astimezone(datetime.UTC)


def normalize_timestamp(raw_timestamp: str | None) -> str:
    """Normalize an optional ISO-8601 timestamp to canonical UTC `YYYY-MM-DDTHH:MM:SSZ`."""
    cleaned = (raw_timestamp or "").strip()
    if not cleaned:
        return datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    parsed = _parse_iso_datetime(cleaned, raw_timestamp or "")
    return parsed.astimezone(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def deterministic_uuid(seed: str) -> str:
    """Generate a reproducible UUIDv5 string from a deterministic seed."""
    return str(uuid.uuid5(NAMESPACE_QA11X, seed))


def write_text_atomic(path: Path, content: str) -> None:
    """Write UTF-8 text atomically via mkstemp sibling file and os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, raw_tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    tmp_path = Path(raw_tmp)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
        tmp_path.chmod(0o644)
        os.replace(tmp_path, path)
    finally:
        if tmp_path.exists():
            tmp_path.unlink()
