# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""Safe read-only `.tar.gz` extraction helper rejecting traversal, links, and duplicates."""

from __future__ import annotations

import re
import tarfile
from pathlib import Path

from compliance_bundle._security import ComplianceBundleError, resolve_contained_path

MAX_ARCHIVE_MEMBERS = 256
MAX_ARCHIVE_BYTES = 64 * 1024 * 1024
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")


def _assert_relative_tar_syntax(raw_name: str) -> None:
    if "\x00" in raw_name or "\\" in raw_name:
        raise ComplianceBundleError(f"[SEC-PATH-01] Unsafe tar member name: {raw_name}")
    if raw_name.startswith("/") or _WINDOWS_DRIVE_RE.match(raw_name):
        raise ComplianceBundleError(f"[SEC-PATH-01] Absolute tar member rejected: {raw_name}")


def _normalize_tar_rel_posix(raw_name: str) -> str:
    raw_parts = raw_name.split("/")
    if ".." in raw_parts:
        raise ComplianceBundleError(f"[SEC-PATH-01] Path traversal tar member rejected: {raw_name}")
    parts = [part for part in raw_parts if part not in ("", ".")]
    if not parts:
        raise ComplianceBundleError(f"[SEC-PATH-01] Empty tar member path rejected: {raw_name}")
    return "/".join(parts)


def _validate_tar_member_name(raw_name: str, seen: set[str]) -> str:
    _assert_relative_tar_syntax(raw_name)
    rel_posix = _normalize_tar_rel_posix(raw_name)
    if rel_posix in seen:
        raise ComplianceBundleError(f"[SEC-PATH-01] Duplicate tar member rejected: {rel_posix}")
    seen.add(rel_posix)
    return rel_posix


def _is_forbidden_member_type(member: tarfile.TarInfo) -> bool:
    if member.issym() or member.islnk():
        return True
    return not (member.isreg() or member.isdir())


def _extract_safe_tar_member(
    tar: tarfile.TarFile, member: tarfile.TarInfo, stage_dir: Path, rel_posix: str
) -> int:
    if _is_forbidden_member_type(member):
        raise ComplianceBundleError(f"[SEC-PATH-01] Non-regular tar member rejected: {member.name}")
    if member.isdir():
        return 0
    stream = tar.extractfile(member)
    if stream is None:
        raise ComplianceBundleError(f"Unreadable tar member: {member.name}")
    data = stream.read()
    target = resolve_contained_path(stage_dir, rel_posix)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
    return len(data)


def extract_archive_safely(archive_path: Path, stage_dir: Path) -> None:
    """Validate and extract regular files from a `.tar.gz` bundle into `stage_dir`."""
    seen: set[str] = set()
    total_bytes = 0
    with tarfile.open(archive_path, mode="r:gz") as tar:
        members = tar.getmembers()
        if len(members) > MAX_ARCHIVE_MEMBERS:
            raise ComplianceBundleError("Archive exceeds maximum allowed member count")
        for member in members:
            rel_posix = _validate_tar_member_name(member.name, seen)
            total_bytes += _extract_safe_tar_member(tar, member, stage_dir, rel_posix)
            if total_bytes > MAX_ARCHIVE_BYTES:
                raise ComplianceBundleError("Archive exceeds maximum allowed uncompressed size")
