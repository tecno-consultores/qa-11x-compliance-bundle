# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""Offline pure-stdlib structural validator for NIST OSCAL 1.1.3 `assessment-results` (REQ-002)."""

from __future__ import annotations

import re
from typing import Any

from compliance_bundle._sarif_validate import assert_no_forbidden_sarif_keys
from compliance_bundle._security import ComplianceBundleError, is_sha256_hex

_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
_ISO_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_FINDING_STATES = frozenset({"satisfied", "not-satisfied"})
_RISK_STATUSES = frozenset(
    {"open", "investigating", "remediating", "deviation-requested", "deviation-approved", "closed"}
)


def _is_uuid(value: Any) -> bool:
    return isinstance(value, str) and bool(_UUID_RE.match(value))


def _is_iso_utc(value: Any) -> bool:
    return isinstance(value, str) and bool(_ISO_UTC_RE.match(value))


def _validate_metadata(meta: Any) -> list[str]:
    if not isinstance(meta, dict):
        return ["assessment-results.metadata must be an object"]
    errs: list[str] = []
    if meta.get("oscal-version") != "1.1.3":
        errs.append(f"oscal-version must be '1.1.3', got {meta.get('oscal-version')!r}")
    if not isinstance(meta.get("title"), str) or not meta["title"]:
        errs.append("metadata.title must be a non-empty string")
    if not _is_iso_utc(meta.get("last-modified")):
        errs.append("metadata.last-modified must be ISO-8601 UTC")
    return errs


def _validate_rlink_hashes(rlink: Any, res_uuid: str) -> list[str]:
    if not isinstance(rlink, dict) or not isinstance(rlink.get("hashes"), list):
        return [f"resource {res_uuid} rlink missing hashes[]"]
    errs: list[str] = []
    for entry in rlink["hashes"]:
        if not isinstance(entry, dict) or entry.get("algorithm") != "SHA-256":
            errs.append(f"resource {res_uuid} hash algorithm must be SHA-256")
            continue
        if not is_sha256_hex(entry.get("value")):
            errs.append(f"resource {res_uuid} hash value must be 64-hex lowercase")
    return errs


def _validate_single_resource(res: Any, seen: set[str]) -> list[str]:
    if not isinstance(res, dict) or not _is_uuid(res.get("uuid")):
        return ["back-matter resource missing valid RFC 4122 uuid"]
    uid = str(res["uuid"])
    errs: list[str] = []
    if uid in seen:
        errs.append(f"Duplicate back-matter resource uuid: {uid}")
    seen.add(uid)
    rlinks = res.get("rlinks")
    if not isinstance(rlinks, list) or not rlinks:
        errs.append(f"resource {uid} missing rlinks[]")
        return errs
    for link in rlinks:
        errs.extend(_validate_rlink_hashes(link, uid))
    return errs


def _validate_back_matter(ar: dict[str, Any]) -> tuple[set[str], list[str]]:
    bm = ar.get("back-matter")
    if not isinstance(bm, dict):
        return set(), ["assessment-results.back-matter must be an object"]
    resources = bm.get("resources")
    if not isinstance(resources, list) or not resources:
        return set(), ["back-matter.resources must be a non-empty array"]
    seen: set[str] = set()
    errs: list[str] = []
    for res in resources:
        errs.extend(_validate_single_resource(res, seen))
    return seen, errs


def _validate_import_ap(ar: dict[str, Any], resource_uuids: set[str]) -> list[str]:
    imp = ar.get("import-ap")
    if not isinstance(imp, dict) or not isinstance(imp.get("href"), str):
        return ["assessment-results.import-ap.href must be a string"]
    href = imp["href"]
    if not href.startswith("#") or href[1:] not in resource_uuids:
        return [f"import-ap.href does not resolve to back-matter resource: {href}"]
    return []


def _validate_relevant_evidence(obs: dict[str, Any], resource_uuids: set[str]) -> list[str]:
    rel = obs.get("relevant-evidence")
    if rel is None:
        return []
    if not isinstance(rel, list) or not rel:
        return ["observation.relevant-evidence must be a non-empty list when present"]
    errs: list[str] = []
    for entry in rel:
        href = entry.get("href") if isinstance(entry, dict) else None
        if not isinstance(href, str) or not href.startswith("#") or href[1:] not in resource_uuids:
            errs.append(f"observation relevant-evidence unresolved href: {href!r}")
    return errs


def _validate_observations(
    result: dict[str, Any], resource_uuids: set[str]
) -> tuple[set[str], list[str]]:
    obs_list = result.get("observations")
    if not isinstance(obs_list, list) or not obs_list:
        return set(), ["result.observations must be a non-empty array"]
    obs_uuids: set[str] = set()
    errs: list[str] = []
    for obs in obs_list:
        if not isinstance(obs, dict) or not _is_uuid(obs.get("uuid")):
            errs.append("observation missing valid uuid")
            continue
        obs_uuids.add(str(obs["uuid"]))
        if not _is_iso_utc(obs.get("collected")):
            errs.append(f"observation {obs['uuid']} collected must be ISO-8601 UTC")
        errs.extend(_validate_relevant_evidence(obs, resource_uuids))
    return obs_uuids, errs


def _validate_related_obs(item: dict[str, Any], obs_uuids: set[str], label: str) -> list[str]:
    refs = item.get("related-observations")
    if refs is None:
        return []
    if not isinstance(refs, list):
        return [f"{label} related-observations must be a list"]
    errs: list[str] = []
    for ref in refs:
        uid = ref.get("observation-uuid") if isinstance(ref, dict) else None
        if uid not in obs_uuids:
            errs.append(f"{label} references unknown observation-uuid: {uid!r}")
    return errs


def _validate_single_finding(finding: Any, obs_uuids: set[str]) -> list[str]:
    if not isinstance(finding, dict) or not _is_uuid(finding.get("uuid")):
        return ["finding missing valid uuid"]
    target = finding.get("target")
    if not isinstance(target, dict):
        return [f"finding {finding['uuid']} missing target"]
    state = target.get("status", {}).get("state") if isinstance(target.get("status"), dict) else ""
    errs: list[str] = []
    if state not in _FINDING_STATES:
        errs.append(f"finding {finding['uuid']} invalid target.status.state: {state!r}")
    errs.extend(_validate_related_obs(finding, obs_uuids, f"finding {finding['uuid']}"))
    return errs


def _validate_findings(result: dict[str, Any], obs_uuids: set[str]) -> list[str]:
    if "findings" not in result:
        return []
    findings = result["findings"]
    if not isinstance(findings, list) or not findings:
        return ["result.findings must be a non-empty list when present"]
    errs: list[str] = []
    for finding in findings:
        errs.extend(_validate_single_finding(finding, obs_uuids))
    return errs


def _validate_single_risk(risk: Any, obs_uuids: set[str]) -> list[str]:
    if not isinstance(risk, dict) or not _is_uuid(risk.get("uuid")):
        return ["risk missing valid uuid"]
    errs: list[str] = []
    if risk.get("status") not in _RISK_STATUSES:
        errs.append(f"risk {risk['uuid']} invalid status: {risk.get('status')!r}")
    if not isinstance(risk.get("statement"), str) or not risk["statement"]:
        errs.append(f"risk {risk['uuid']} missing statement")
    errs.extend(_validate_related_obs(risk, obs_uuids, f"risk {risk['uuid']}"))
    return errs


def _validate_risks(result: dict[str, Any], obs_uuids: set[str]) -> list[str]:
    if "risks" not in result:
        return []
    risks = result["risks"]
    if not isinstance(risks, list) or not risks:
        return ["result.risks must be a non-empty list when present"]
    errs: list[str] = []
    for risk in risks:
        errs.extend(_validate_single_risk(risk, obs_uuids))
    return errs


def _validate_single_result(result: Any, resource_uuids: set[str]) -> list[str]:
    if not isinstance(result, dict) or not _is_uuid(result.get("uuid")):
        return ["result missing valid uuid"]
    errs: list[str] = []
    if not _is_iso_utc(result.get("start")) or not _is_iso_utc(result.get("end")):
        errs.append("result start/end must be ISO-8601 UTC")
    obs_uuids, obs_errs = _validate_observations(result, resource_uuids)
    errs.extend(obs_errs)
    errs.extend(_validate_findings(result, obs_uuids))
    errs.extend(_validate_risks(result, obs_uuids))
    return errs


def _check_no_source_keys(doc: dict[str, Any]) -> list[str]:
    try:
        assert_no_forbidden_sarif_keys(doc, "oscal-assessment-results.json")
    except ComplianceBundleError as exc:
        return [str(exc)]
    return []


def validate_oscal_113(doc: dict[str, Any]) -> list[str]:
    """Validate NIST OSCAL 1.1.3 `assessment-results` structure offline; return error list."""
    ar = doc.get("assessment-results")
    if not isinstance(ar, dict):
        return ["Root object must contain 'assessment-results'"]
    errs: list[str] = _check_no_source_keys(doc)
    if not _is_uuid(ar.get("uuid")):
        errs.append("assessment-results.uuid must be a valid RFC 4122 UUID")
    errs.extend(_validate_metadata(ar.get("metadata")))
    resource_uuids, bm_errs = _validate_back_matter(ar)
    errs.extend(bm_errs)
    errs.extend(_validate_import_ap(ar, resource_uuids))
    results = ar.get("results")
    if not isinstance(results, list) or not results:
        errs.append("assessment-results.results must be a non-empty array")
        return errs
    for result in results:
        errs.extend(_validate_single_result(result, resource_uuids))
    return errs
