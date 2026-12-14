# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""Deterministic reproducible `.tar.gz` packager (mtime=0, uid=0, gid=0, mkstemp)."""

from __future__ import annotations

import gzip
import os
import tarfile
import tempfile
from pathlib import Path
from typing import BinaryIO

from compliance_bundle._security import (
    ComplianceBundleError,
    resolve_contained_path,
    sha256_file,
)


def _normalize_tarinfo(rel_posix: str, source_file: Path) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name=rel_posix)
    info.size = source_file.stat().st_size
    info.mtime = 0
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""
    info.mode = 0o644
    info.type = tarfile.REGTYPE
    return info


def _collect_sorted_files(bundle_dir: Path) -> list[tuple[str, Path]]:
    root_real = bundle_dir.resolve()
    files: list[tuple[str, Path]] = []
    for candidate in sorted(root_real.rglob("*"), key=lambda item: item.as_posix()):
        rel = candidate.relative_to(root_real).as_posix()
        safe = resolve_contained_path(root_real, rel)
        if safe.is_file():
            files.append((rel, safe))
    return files


def _write_tar_gz_stream(raw_fh: BinaryIO, entries: list[tuple[str, Path]]) -> None:
    with gzip.GzipFile(filename="", mode="wb", fileobj=raw_fh, mtime=0, compresslevel=9) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as tar:
            for rel_posix, src in entries:
                with src.open("rb") as file_fh:
                    tar.addfile(_normalize_tarinfo(rel_posix, src), file_fh)


def create_deterministic_archive(bundle_dir: Path, archive_path: Path) -> str:
    """Package `bundle_dir` into a bit-for-bit reproducible `.tar.gz` and return SHA-256."""
    if not bundle_dir.is_dir():
        raise ComplianceBundleError(f"Bundle directory does not exist: {bundle_dir}")
    resolved_bundle = bundle_dir.resolve()
    if archive_path.resolve().is_relative_to(resolved_bundle):
        raise ComplianceBundleError("Archive path must reside outside the bundle directory")
    archive_path.parent.mkdir(parents=True, exist_ok=True)
    entries = _collect_sorted_files(resolved_bundle)
    fd, raw_tmp = tempfile.mkstemp(
        dir=archive_path.parent, prefix=f".{archive_path.name}.", suffix=".tmp"
    )
    tmp_archive = Path(raw_tmp)
    try:
        with os.fdopen(fd, "wb") as raw_fh:
            _write_tar_gz_stream(raw_fh, entries)
        tmp_archive.chmod(0o644)
        os.replace(tmp_archive, archive_path)
    finally:
        if tmp_archive.exists():
            tmp_archive.unlink()
    return sha256_file(archive_path)
