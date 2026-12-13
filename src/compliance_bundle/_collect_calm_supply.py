# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""FINOS CALM architecture and supply-chain (CycloneDX, OpenVEX, fleet.lock) collectors."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from compliance_bundle._models import (
    CalmControl,
    CalmEvidence,
    CalmNode,
    CalmRelationship,
    FleetLockSummary,
    OpenVexSummary,
    SbomSummary,
    SourceDigest,
    SupplyChainEvidence,
    as_dict,
    as_list,
    first_text,
    iter_contained_glob,
    path_present,
)
from compliance_bundle._security import (
    ComplianceBundleError,
    load_json_strict,
    redact_text,
    resolve_contained_path,
    sha256_file,
)

CALM_DIR_REL = Path("architecture")
SBOM_DIR_REL = Path("sbom")
OPENVEX_REL = Path(".openvex.json")
FLEET_LOCK_CANDIDATES: tuple[Path, ...] = (
    Path("fleet.lock.json"),
    Path("dist/fleet.lock.json"),
)


def _parse_calm_nodes(raw_nodes: Any) -> list[CalmNode]:
    return [
        CalmNode(
            unique_id=str(node.get("unique-id", "")),
            node_type=str(node.get("node-type", "")),
            name=str(node.get("name", "")),
        )
        for node in as_list(raw_nodes)
        if isinstance(node, dict)
    ]


def _parse_calm_relationship_item(item: dict[str, Any]) -> CalmRelationship:
    connects = as_dict(as_dict(item.get("relationship-type")).get("connects"))
    src = str(as_dict(connects.get("source")).get("node", ""))
    dst = str(as_dict(connects.get("destination")).get("node", ""))
    meta = as_dict(item.get("metadata"))
    protocol = first_text(item.get("protocol"), meta.get("protocol"), "unspecified")
    return CalmRelationship(
        unique_id=str(item.get("unique-id", "")),
        source=src,
        destination=dst,
        protocol=protocol,
    )


def _parse_calm_relationships(raw_rels: Any) -> list[CalmRelationship]:
    return [
        _parse_calm_relationship_item(item) for item in as_list(raw_rels) if isinstance(item, dict)
    ]


def _parse_calm_control_entry(key: str, raw: dict[str, Any]) -> CalmControl:
    reqs = as_list(raw.get("requirements"))
    first_cfg = as_dict(as_dict(reqs[0]).get("config")) if reqs else {}
    return CalmControl(
        control_key=key,
        control_id=first_text(first_cfg.get("control-id"), key.upper()),
        name=first_text(first_cfg.get("name"), key),
        description=redact_text(first_text(raw.get("description"), first_cfg.get("description"))),
        nodes=tuple(str(n) for n in as_list(raw.get("nodes"))),
        relationships=tuple(str(r) for r in as_list(raw.get("relationships"))),
    )


def _parse_calm_controls(raw_controls: Any) -> list[CalmControl]:
    return [
        _parse_calm_control_entry(str(key), val)
        for key, val in sorted(as_dict(raw_controls).items())
        if isinstance(val, dict)
    ]


def collect_calm(repo_root: Path) -> CalmEvidence:
    """Collect FINOS CALM architecture nodes, relationships, and controls."""
    root_real = repo_root.resolve()
    sources: list[SourceDigest] = []
    nodes: list[CalmNode] = []
    relationships: list[CalmRelationship] = []
    controls: list[CalmControl] = []
    for safe_file in iter_contained_glob(repo_root, CALM_DIR_REL, "*.calm.json"):
        rel_posix = safe_file.relative_to(root_real).as_posix()
        doc = load_json_strict(repo_root, rel_posix)
        if not isinstance(doc, dict):
            raise ComplianceBundleError(f"CALM document must be a JSON object: {rel_posix}")
        sources.append(SourceDigest(rel_posix, sha256_file(safe_file)))
        nodes.extend(_parse_calm_nodes(doc.get("nodes")))
        relationships.extend(_parse_calm_relationships(doc.get("relationships")))
        controls.extend(_parse_calm_controls(doc.get("controls")))
    return CalmEvidence(
        source_files=tuple(sources),
        nodes=tuple(sorted(nodes, key=lambda n: n.unique_id)),
        relationships=tuple(sorted(relationships, key=lambda r: r.unique_id)),
        controls=tuple(sorted(controls, key=lambda c: c.control_id)),
    )


def _summarize_sbom(repo_root: Path, rel_posix: str, safe_file: Path) -> SbomSummary:
    doc = load_json_strict(repo_root, rel_posix)
    if not isinstance(doc, dict):
        raise ComplianceBundleError(f"CycloneDX SBOM must be a JSON object: {rel_posix}")
    return SbomSummary(
        source_file=rel_posix,
        sha256=sha256_file(safe_file),
        bom_format=str(doc.get("bomFormat", "CycloneDX")),
        spec_version=str(doc.get("specVersion", "unknown")),
        component_count=len(as_list(doc.get("components"))),
    )


def _collect_sboms(repo_root: Path) -> tuple[SbomSummary, ...]:
    root_real = repo_root.resolve()
    discovered: dict[str, Path] = {}
    for rel_dir in (Path("."), SBOM_DIR_REL):
        for safe_file in iter_contained_glob(repo_root, rel_dir, "*.cdx.json"):
            discovered.setdefault(safe_file.relative_to(root_real).as_posix(), safe_file)
    return tuple(
        _summarize_sbom(repo_root, rel_posix, discovered[rel_posix])
        for rel_posix in sorted(discovered)
    )


def _collect_openvex(repo_root: Path) -> OpenVexSummary | None:
    if not path_present(repo_root / OPENVEX_REL):
        return None
    safe_file = resolve_contained_path(repo_root, OPENVEX_REL)
    doc = load_json_strict(repo_root, OPENVEX_REL)
    if not isinstance(doc, dict):
        raise ComplianceBundleError("OpenVEX document must be a JSON object")
    statements = as_list(doc.get("statements"))
    counts: dict[str, int] = {}
    for stmt in statements:
        if isinstance(stmt, dict):
            status = str(stmt.get("status", "unknown"))
            counts[status] = counts.get(status, 0) + 1
    return OpenVexSummary(
        source_file=OPENVEX_REL.as_posix(),
        sha256=sha256_file(safe_file),
        statement_count=len(statements),
        status_counts=tuple(sorted(counts.items())),
    )


def _count_fleet_images(raw_images: Any) -> tuple[int, int]:
    images = [item for item in as_list(raw_images) if isinstance(item, dict)]
    certified = sum(1 for item in images if item.get("certified"))
    return (len(images), certified)


def _summarize_fleet_lock(repo_root: Path, rel_path: Path) -> FleetLockSummary:
    safe_file = resolve_contained_path(repo_root, rel_path)
    doc = load_json_strict(repo_root, rel_path)
    if not isinstance(doc, dict):
        raise ComplianceBundleError(f"fleet.lock.json must be a JSON object: {rel_path}")
    total_images, certified = _count_fleet_images(doc.get("images"))
    raw_cert_at = doc.get("certified_at")
    return FleetLockSummary(
        source_file=rel_path.as_posix(),
        sha256=sha256_file(safe_file),
        schema_version=str(doc.get("schema_version", "1.0")),
        manifest_sha256=str(doc.get("manifest_sha256", "")),
        certified_at=str(raw_cert_at) if raw_cert_at is not None else None,
        total_images=total_images,
        certified_images=certified,
    )


def _collect_fleet_lock(repo_root: Path) -> FleetLockSummary | None:
    for rel_path in FLEET_LOCK_CANDIDATES:
        if path_present(repo_root / rel_path):
            return _summarize_fleet_lock(repo_root, rel_path)
    return None


def collect_supply_chain(repo_root: Path) -> SupplyChainEvidence:
    """Collect CycloneDX SBOMs, OpenVEX statements, and optional fleet.lock.json."""
    return SupplyChainEvidence(
        sboms=_collect_sboms(repo_root),
        openvex=_collect_openvex(repo_root),
        fleet_lock=_collect_fleet_lock(repo_root),
    )
