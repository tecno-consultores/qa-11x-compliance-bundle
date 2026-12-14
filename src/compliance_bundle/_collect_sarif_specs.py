# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""SARIF v2.1.0 (R6 unified 4-level profile) and EARS specification collectors."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from compliance_bundle._models import (
    EarsRequirement,
    SarifEvidence,
    SarifFinding,
    SarifSuppression,
    SourceDigest,
    SpecEvidence,
    as_dict,
    as_list,
    iter_contained_glob,
)
from compliance_bundle._sarif_validate import (
    assert_no_forbidden_sarif_keys,
    resolve_sarif_severity_r6,
    validate_sarif_uri,
)
from compliance_bundle._security import (
    ComplianceBundleError,
    load_json_strict,
    redact_text,
    sha256_file,
)

SARIF_SEARCH_DIRS: tuple[Path, ...] = (
    Path(".agents/artifacts"),
    Path(".agents/.cache/sarif"),
)
SPECS_DIR_REL = Path("docs/specs/features")

_SPEC_STATUS_RE = re.compile(r"^\s*[-*]?\s*\*{0,2}Status:\*{0,2}\s*([A-Za-z_-]+)", re.IGNORECASE)
_REQ_BULLET_RE = re.compile(
    r"^\s*[-*]\s*\*{0,2}(REQ-\d+)\*{0,2}(?:\s*`?\[(MUST|SHOULD|MAY)\]`)?[^:]*:\s*(.+)$"
)
_MATRIX_ROW_RE = re.compile(r"^\|\s*`?(REQ-\d+)`?\s*\|")
_BACKTICK_RE = re.compile(r"`([^`]+)`")
_CONTROL_REF_RE = re.compile(
    r"\b(?:SEC-(?:CI-[A-Z0-9-]+|RSC-\d+|MOB-\d+|WS-[A-Z0-9-]+|PATH-\d+|\d+)"
    r"|QA-[A-Z0-9]+(?:-[A-Z0-9]+)+|UI-11X-\d+|CALM-[A-Z0-9-]+)\b"
)


def _parse_positive_line(raw_line: Any) -> int | None:
    if isinstance(raw_line, bool) or not isinstance(raw_line, int):
        return None
    return raw_line if raw_line >= 1 else None


def _extract_sarif_location(result: dict[str, Any], source_rel: str) -> tuple[str, int | None]:
    locations = as_list(result.get("locations"))
    if not locations:
        return (".", None)
    phys = as_dict(as_dict(locations[0]).get("physicalLocation"))
    art = as_dict(phys.get("artifactLocation"))
    region = as_dict(phys.get("region"))
    line = _parse_positive_line(region.get("startLine"))
    return (validate_sarif_uri(str(art.get("uri", ".")), source_rel), line)


def _extract_sarif_suppressions(result: dict[str, Any]) -> tuple[SarifSuppression, ...]:
    entries: list[SarifSuppression] = []
    for item in as_list(result.get("suppressions")):
        if not isinstance(item, dict):
            continue
        entries.append(
            SarifSuppression(
                kind=str(item.get("kind", "inSource")),
                status=str(item.get("status", "accepted")).lower(),
                justification=redact_text(str(item.get("justification", ""))),
            )
        )
    return tuple(entries)


def _extract_fingerprint(result: dict[str, Any]) -> str | None:
    raw = as_dict(result.get("partialFingerprints")).get("primaryLocationLineHash")
    if isinstance(raw, str) and raw.strip():
        return raw.strip()
    return None


def _parse_sarif_result(
    result: dict[str, Any], rules: dict[str, dict[str, Any]], source_rel: str
) -> SarifFinding:
    rule_id = str(result.get("ruleId", "UNKNOWN")).strip() or "UNKNOWN"
    msg_obj = result.get("message")
    raw_msg = msg_obj.get("text", "") if isinstance(msg_obj, dict) else str(msg_obj or "")
    uri, line = _extract_sarif_location(result, source_rel)
    return SarifFinding(
        rule_id=rule_id,
        severity=resolve_sarif_severity_r6(result, rules.get(rule_id, {})),
        message=redact_text(str(raw_msg)),
        artifact_uri=uri,
        start_line=line,
        source_file=source_rel,
        suppressions=_extract_sarif_suppressions(result),
        fingerprint=_extract_fingerprint(result),
    )


def _index_run_rules(run_dict: dict[str, Any]) -> dict[str, dict[str, Any]]:
    driver = as_dict(as_dict(run_dict.get("tool")).get("driver"))
    return {
        str(rule["id"]): rule
        for rule in as_list(driver.get("rules"))
        if isinstance(rule, dict) and isinstance(rule.get("id"), str)
    }


def _extract_run_findings(run: Any, source_rel: str) -> list[SarifFinding]:
    run_dict = as_dict(run)
    rules = _index_run_rules(run_dict)
    return [
        _parse_sarif_result(entry, rules, source_rel)
        for entry in as_list(run_dict.get("results"))
        if isinstance(entry, dict)
    ]


def _parse_sarif_document(doc: Any, source_rel: str) -> list[SarifFinding]:
    if not isinstance(doc, dict):
        raise ComplianceBundleError(f"SARIF root must be an object: {source_rel}")
    assert_no_forbidden_sarif_keys(doc, source_rel)
    findings: list[SarifFinding] = []
    for run in as_list(doc.get("runs")):
        findings.extend(_extract_run_findings(run, source_rel))
    return findings


def _discover_sarif_files(repo_root: Path) -> list[tuple[str, Path]]:
    root_real = repo_root.resolve()
    discovered: dict[str, Path] = {}
    for rel_dir in SARIF_SEARCH_DIRS:
        for safe_file in iter_contained_glob(repo_root, rel_dir, "*.sarif"):
            rel_posix = safe_file.relative_to(root_real).as_posix()
            discovered.setdefault(rel_posix, safe_file)
    return [(key, discovered[key]) for key in sorted(discovered)]


def collect_sarif(repo_root: Path) -> SarifEvidence:
    """Collect redacted SARIF v2.1.0 findings (R6 4-level profile, zero source snippets)."""
    sources: list[SourceDigest] = []
    findings: list[SarifFinding] = []
    for rel_posix, safe_file in _discover_sarif_files(repo_root):
        doc = load_json_strict(repo_root, rel_posix)
        sources.append(SourceDigest(rel_posix, sha256_file(safe_file)))
        findings.extend(_parse_sarif_document(doc, rel_posix))
    findings.sort(
        key=lambda item: (
            item.rule_id,
            item.severity,
            item.artifact_uri,
            item.start_line or 0,
            item.source_file,
        )
    )
    return SarifEvidence(source_files=tuple(sources), findings=tuple(findings))


def _extract_matrix_tests(lines: list[str]) -> dict[str, tuple[str, ...]]:
    refs: dict[str, tuple[str, ...]] = {}
    for line in lines:
        match = _MATRIX_ROW_RE.match(line.strip())
        if not match:
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if len(cells) >= 5:
            refs[match.group(1)] = tuple(sorted(set(_BACKTICK_RE.findall(cells[4]))))
    return refs


def _extract_spec_status(lines: list[str]) -> str:
    for line in lines[:25]:
        match = _SPEC_STATUS_RE.match(line)
        if match:
            return match.group(1).upper()
    return "UNKNOWN"


def _parse_spec_file(rel_posix: str, text: str) -> list[EarsRequirement]:
    lines = text.splitlines()
    spec_status = _extract_spec_status(lines)
    matrix_tests = _extract_matrix_tests(lines)
    reqs: list[EarsRequirement] = []
    for line in lines:
        match = _REQ_BULLET_RE.match(line)
        if not match:
            continue
        req_id = match.group(1)
        priority = (match.group(2) or "MUST").upper()
        body = redact_text(match.group(3).strip())
        controls = tuple(sorted(set(_CONTROL_REF_RE.findall(body))))
        reqs.append(
            EarsRequirement(
                req_id=req_id,
                spec_file=rel_posix,
                status=spec_status,
                priority=priority,
                summary=body[:240],
                test_refs=matrix_tests.get(req_id, ()),
                referenced_controls=controls,
            )
        )
    return reqs


def collect_specs(repo_root: Path) -> SpecEvidence:
    """Collect EARS requirements from `docs/specs/features/*.spec.md`."""
    root_real = repo_root.resolve()
    sources: list[SourceDigest] = []
    requirements: list[EarsRequirement] = []
    for safe_file in iter_contained_glob(repo_root, SPECS_DIR_REL, "*.spec.md"):
        rel_posix = safe_file.relative_to(root_real).as_posix()
        text = safe_file.read_text(encoding="utf-8")
        sources.append(SourceDigest(rel_posix, sha256_file(safe_file)))
        requirements.extend(_parse_spec_file(rel_posix, text))
    requirements.sort(key=lambda item: (item.spec_file, item.req_id))
    return SpecEvidence(source_files=tuple(sources), requirements=tuple(requirements))
