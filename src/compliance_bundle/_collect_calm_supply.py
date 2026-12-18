# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""FINOS CALM architecture and supply-chain (CycloneDX, OpenVEX, fleet.lock) collectors."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from compliance_bundle._collect_vex_ci import (
    SBOM_DIR_REL,
    collect_openvex_docs,
    extract_cyclonedx_vex,
    validate_fleet_lock_doc,
)
from compliance_bundle._models import (
    CalmControl,
    CalmEvidence,
    CalmNode,
    CalmRelationship,
    FleetLockSummary,
    SbomSummary,
    SourceDigest,
    SupplyChainEvidence,
    VexStatement,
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
CALM_PATTERNS: tuple[str, ...] = ("calm.json", "*.calm.json")
SBOM_PATTERNS: tuple[str, ...] = ("sbom.cyclonedx.json", "*.cdx.json")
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


_CALM_MULTI_NODE_KEYS: tuple[tuple[str, str], ...] = (
    ("interacts", "actor"),
    ("deployed-in", "container"),
    ("composed-of", "container"),
)


def _str_field(mapping: dict[str, Any], key: str) -> str:
    raw = mapping.get(key)
    return raw.strip() if isinstance(raw, str) else ""


def _join_calm_nodes(raw_nodes: Any) -> str:
    nodes = [node.strip() for node in as_list(raw_nodes) if isinstance(node, str) and node.strip()]
    return ",".join(nodes)


def _extract_connects_endpoints(block: dict[str, Any]) -> tuple[str, str, str]:
    src = _str_field(as_dict(block.get("source")), "node")
    dst = _str_field(as_dict(block.get("destination")), "node")
    return ("connects", src, dst)


def _extract_calm_endpoints(rel_type: dict[str, Any]) -> tuple[str, str, str]:
    connects = rel_type.get("connects")
    if isinstance(connects, dict):
        return _extract_connects_endpoints(connects)
    for kind, source_key in _CALM_MULTI_NODE_KEYS:
        block = rel_type.get(kind)
        if isinstance(block, dict):
            return (kind, _str_field(block, source_key), _join_calm_nodes(block.get("nodes")))
    return ("unknown", "", "")


def _parse_calm_relationship_item(item: dict[str, Any]) -> CalmRelationship:
    rel_kind, src, dst = _extract_calm_endpoints(as_dict(item.get("relationship-type")))
    meta = as_dict(item.get("metadata"))
    protocol = first_text(item.get("protocol"), meta.get("protocol"), "unspecified")
    return CalmRelationship(
        unique_id=str(item.get("unique-id", "")),
        source=src,
        destination=dst,
        protocol=protocol,
        relationship_type=rel_kind,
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


def _discover_calm_files(repo_root: Path) -> list[tuple[str, Path]]:
    root_real = repo_root.resolve()
    discovered: dict[str, Path] = {}
    for pattern in CALM_PATTERNS:
        for safe_file in iter_contained_glob(repo_root, CALM_DIR_REL, pattern):
            discovered.setdefault(safe_file.relative_to(root_real).as_posix(), safe_file)
    return [(key, discovered[key]) for key in sorted(discovered)]


def collect_calm(repo_root: Path) -> CalmEvidence:
    """Collect FINOS CALM nodes, relationships, and controls from `{calm.json,*.calm.json}`."""
    sources: list[SourceDigest] = []
    nodes: list[CalmNode] = []
    relationships: list[CalmRelationship] = []
    controls: list[CalmControl] = []
    for rel_posix, safe_file in _discover_calm_files(repo_root):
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


def _summarize_sbom_and_vex(
    repo_root: Path, rel_posix: str, safe_file: Path
) -> tuple[SbomSummary, list[VexStatement]]:
    doc = load_json_strict(repo_root, rel_posix)
    if not isinstance(doc, dict):
        raise ComplianceBundleError(f"CycloneDX SBOM must be a JSON object: {rel_posix}")
    summary = SbomSummary(
        source_file=rel_posix,
        sha256=sha256_file(safe_file),
        bom_format=str(doc.get("bomFormat", "CycloneDX")),
        spec_version=str(doc.get("specVersion", "unknown")),
        component_count=len(as_list(doc.get("components"))),
    )
    return summary, extract_cyclonedx_vex(doc, rel_posix)


def _discover_sbom_files(repo_root: Path) -> list[tuple[str, Path]]:
    root_real = repo_root.resolve()
    discovered: dict[str, Path] = {}
    for rel_dir in (Path("."), SBOM_DIR_REL):
        for pattern in SBOM_PATTERNS:
            for safe_file in iter_contained_glob(repo_root, rel_dir, pattern):
                discovered.setdefault(safe_file.relative_to(root_real).as_posix(), safe_file)
    return [(key, discovered[key]) for key in sorted(discovered)]


def _collect_sboms_with_vex(
    repo_root: Path,
) -> tuple[tuple[SbomSummary, ...], list[VexStatement]]:
    sboms: list[SbomSummary] = []
    vex_items: list[VexStatement] = []
    for rel_posix, safe_file in _discover_sbom_files(repo_root):
        summary, statements = _summarize_sbom_and_vex(repo_root, rel_posix, safe_file)
        sboms.append(summary)
        vex_items.extend(statements)
    return tuple(sboms), vex_items


def _count_fleet_images(raw_images: Any) -> tuple[int, int]:
    images = [item for item in as_list(raw_images) if isinstance(item, dict)]
    certified = sum(1 for item in images if item.get("certified"))
    return (len(images), certified)


def _summarize_fleet_lock(repo_root: Path, rel_path: Path) -> FleetLockSummary:
    safe_file = resolve_contained_path(repo_root, rel_path)
    doc = validate_fleet_lock_doc(load_json_strict(repo_root, rel_path), rel_path)
    total_images, certified = _count_fleet_images(doc.get("images"))
    raw_cert_at = doc.get("certified_at")
    return FleetLockSummary(
        source_file=rel_path.as_posix(),
        sha256=sha256_file(safe_file),
        schema_version=str(doc["schema_version"]),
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
    """Collect CycloneDX SBOM/VEX, OpenVEX v0.2.0 docs, and optional fleet.lock.json."""
    sboms, cdx_vex = _collect_sboms_with_vex(repo_root)
    openvex_docs, openvex_stmts = collect_openvex_docs(repo_root)
    combined_vex = sorted(
        (*cdx_vex, *openvex_stmts),
        key=lambda item: (item.vulnerability_id, item.source_file, item.status),
    )
    return SupplyChainEvidence(
        sboms=sboms,
        openvex=openvex_docs[0] if openvex_docs else None,
        fleet_lock=_collect_fleet_lock(repo_root),
        openvex_docs=openvex_docs,
        vex_statements=tuple(combined_vex),
    )
